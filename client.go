// Package posthog provides host-agnostic server-side PostHog analytics (Capture, Batch,
// CaptureException, Identify, Alias, GroupIdentify with $device_id stitching), cached feature
// flag evaluation, consent-aware client configuration, and an opt-in allowlisted first-party
// reverse proxy for Laravel for Go.
package posthog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/cache"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"
)

const (
	libName             = "laravel-go-posthog"
	libVersion          = "0.2.0"
	maxDeviceIDLen      = 128
	maxResponseBody     = 2 << 20 // 2 MiB
	maxFlagCacheEntries = 10_000
)

type flagCacheItem struct {
	resp      FeatureFlagsResponse
	expiresAt time.Time
}

// Client is the Laravel package & service for PostHog analytics, feature flags, and proxy routing.
type Client struct {
	configure []func(*Config)

	mu             sync.RWMutex
	cfg            Config
	httpClient     *http.Client
	trustedProxies []netip.Prefix
	nowFn          func() time.Time

	flagMu    sync.RWMutex
	flagCache map[string]flagCacheItem
}

// New creates a new posthog Laravel package.
func New(configure ...func(*Config)) *Client {
	return &Client{configure: configure}
}

// NewClient constructs a standalone PostHog Client without booting a Laravel application.
func NewClient(cfg Config) *Client {
	c := &Client{}
	c.init(cfg)
	return c
}

// Register installs PostHog into a Laravel application and mounts the opt-in first-party reverse
// proxy routes on app.Bare (no CSRF/session middleware; handler fails closed with 404 unless both
// POSTHOG_ENABLED=true and POSTHOG_PROXY_ENABLED=true).
func (c *Client) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.Enabled = env.Bool("POSTHOG_ENABLED", false)
	cfg.APIKey = env.String("POSTHOG_API_KEY", env.String("POSTHOG_KEY", ""))
	cfg.PersonalAPIKey = env.String("POSTHOG_PERSONAL_API_KEY", "")
	cfg.Host = env.String("POSTHOG_HOST", DefaultHost)
	cfg.AllowInsecureHost = env.Bool("POSTHOG_ALLOW_INSECURE_HOST", false)
	cfg.TimeoutSecs = env.Int("POSTHOG_TIMEOUT_SECS", DefaultTimeoutSecs)
	cfg.AppName = env.String("POSTHOG_APP_NAME", "")
	cfg.ProxyEnabled = env.Bool("POSTHOG_PROXY_ENABLED", false)
	cfg.ProxyPath = env.String("POSTHOG_PROXY_PATH", DefaultProxyPath)
	if rawCIDRs := strings.TrimSpace(env.String("POSTHOG_TRUSTED_PROXY_CIDRS", "")); rawCIDRs != "" {
		for part := range strings.SplitSeq(rawCIDRs, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.TrustedProxyCIDRs = append(cfg.TrustedProxyCIDRs, trimmed)
			}
		}
	}
	cfg.Autocapture = env.Bool("POSTHOG_AUTOCAPTURE", true)
	cfg.CapturePageview = env.Bool("POSTHOG_CAPTURE_PAGEVIEW", false)
	cfg.CapturePageleave = env.Bool("POSTHOG_CAPTURE_PAGELEAVE", true)
	cfg.CaptureExceptions = env.Bool("POSTHOG_CAPTURE_EXCEPTIONS", true)
	cfg.SessionRecording = env.Bool("POSTHOG_SESSION_RECORDING", false)
	cfg.PersonProfiles = env.String("POSTHOG_PERSON_PROFILES", "identified_only")
	cfg.RespectConsent = env.Bool("POSTHOG_RESPECT_CONSENT", false)
	cfg.FlagCacheTTLSecs = env.Int("POSTHOG_FLAG_CACHE_TTL_SECS", DefaultFlagCacheTTLSecs)

	for _, fn := range c.configure {
		if fn != nil {
			fn(&cfg)
		}
	}

	prefix, err := cfg.NormalizedProxyPath()
	if err != nil {
		if cfg.ProxyEnabled {
			return err
		}
		prefix = DefaultProxyPath
	}
	if _, err := cfg.ValidatedTrustedProxyPrefixes(); err != nil && cfg.ProxyEnabled {
		return err
	}

	c.init(cfg)
	app.Services(c)

	wildcard := prefix + "/{rest...}"
	app.Bare(func(route *routing.Router, _ *config.Config) {
		route.Post(wildcard, c.ProxyHandler).Name("posthog.proxy.post")
		route.Get(wildcard, c.ProxyHandler).Name("posthog.proxy.get")
	})

	return nil
}

// From returns the PostHog Client installed in ctx's Laravel application.
func From(ctx context.Context) *Client {
	return laravel.ServicesOf[*Client](ctx)
}

func noRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func (c *Client) init(cfg Config) {
	var httpClient *http.Client
	if cfg.HTTPClient == nil {
		httpClient = &http.Client{
			Timeout:       cfg.Timeout(),
			CheckRedirect: noRedirect,
		}
	} else {
		cp := *cfg.HTTPClient
		if cp.CheckRedirect == nil {
			cp.CheckRedirect = noRedirect
		}
		httpClient = &cp
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	trustedProxies, err := cfg.ValidatedTrustedProxyPrefixes()
	if err != nil {
		// Fail closed if any configured CIDR is malformed.
		trustedProxies = nil
	}

	cfg.TrustedProxyCIDRs = slices.Clone(cfg.TrustedProxyCIDRs)

	c.mu.Lock()
	c.cfg = cfg
	c.httpClient = httpClient
	c.trustedProxies = trustedProxies
	c.nowFn = nowFn
	c.mu.Unlock()

	c.flagMu.Lock()
	c.flagCache = make(map[string]flagCacheItem)
	c.flagMu.Unlock()
}

// Config returns a copy of the active Config.
func (c *Client) Config() Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.cfg
	cp.TrustedProxyCIDRs = slices.Clone(c.cfg.TrustedProxyCIDRs)
	return cp
}

// IsActive returns true when PostHog is enabled with a valid API key and host.
func (c *Client) IsActive() bool {
	cfg := c.Config()
	if !cfg.Enabled {
		return false
	}
	if _, err := cfg.ValidatedAPIKey(); err != nil {
		return false
	}
	if _, err := cfg.ValidatedHost(); err != nil {
		return false
	}
	return true
}

// ClientConfig builds sanitized public frontend configuration (never includes PersonalAPIKey).
// When RespectConsent is true, returns a disabled config unless analyticsConsented is non-nil and true.
// When ProxyEnabled is true, points APIHost to ProxyPath.
func (c *Client) ClientConfig(analyticsConsented *bool) ClientConfig {
	cfg := c.Config()
	if !c.IsActive() {
		return DisabledClientConfig(cfg.RespectConsent)
	}
	if cfg.RespectConsent && (analyticsConsented == nil || !*analyticsConsented) {
		return DisabledClientConfig(true)
	}
	apiKey, err := cfg.ValidatedAPIKey()
	if err != nil {
		return DisabledClientConfig(cfg.RespectConsent)
	}

	var apiHost string
	if cfg.ProxyEnabled {
		p, err := cfg.NormalizedProxyPath()
		if err != nil {
			// Fail closed rather than silently bypassing the configured first-party proxy.
			return DisabledClientConfig(cfg.RespectConsent)
		}
		apiHost = p
	}
	if apiHost == "" {
		h, err := cfg.ValidatedHost()
		if err != nil {
			return DisabledClientConfig(cfg.RespectConsent)
		}
		apiHost = h
	}

	return ClientConfig{
		Enabled:           true,
		APIKey:            apiKey,
		APIHost:           apiHost,
		Autocapture:       cfg.Autocapture,
		CapturePageview:   cfg.CapturePageview,
		CapturePageleave:  cfg.CapturePageleave,
		CaptureExceptions: cfg.CaptureExceptions,
		SessionRecording:  cfg.SessionRecording,
		PersonProfiles:    cfg.NormalizedPersonProfiles(),
		RespectConsent:    cfg.RespectConsent,
		AppName:           cfg.NormalizedAppName(),
	}
}

// ExtractDeviceID extracts PostHog's browser $device_id from either the X-PostHog-Device-Id header
// or the standard ph_<api_key>_posthog cookie so server-side funnel events stitch onto anonymous journeys.
func (c *Client) ExtractDeviceID(r *web.Request) (string, bool) {
	if r == nil {
		return "", false
	}
	if raw := r.Header.Get("X-PostHog-Device-Id"); raw != "" {
		if valid, ok := sanitizeDeviceID(raw); ok {
			return valid, true
		}
	}
	cfg := c.Config()
	key, err := cfg.ValidatedAPIKey()
	if err != nil {
		return "", false
	}
	cookieName := "ph_" + key + "_posthog"
	rawCookie := r.CookieValue(cookieName)
	if rawCookie == "" {
		return "", false
	}
	return ParseDeviceIDFromCookie(rawCookie)
}

// ParseDeviceIDFromCookie extracts and validates $device_id from a URL-encoded or raw JSON PostHog cookie.
func ParseDeviceIDFromCookie(rawCookie string) (string, bool) {
	decoded, err := url.QueryUnescape(rawCookie)
	if err != nil {
		decoded = rawCookie
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(decoded), &obj); err != nil {
		if err := json.Unmarshal([]byte(rawCookie), &obj); err != nil {
			return "", false
		}
	}
	rawID, ok := obj["$device_id"].(string)
	if !ok {
		return "", false
	}
	return sanitizeDeviceID(rawID)
}

// Capture sends a single server-side event to POST /capture/. No-ops cleanly when disabled.
func (c *Client) Capture(ctx context.Context, event CaptureEvent) error {
	cfg := c.Config()
	if !cfg.Enabled {
		return nil
	}
	if err := validateEvent(event); err != nil {
		return err
	}
	host, apiKey, err := c.ready(&cfg)
	if err != nil {
		return err
	}
	payload := map[string]any{
		"api_key":     apiKey,
		"event":       event.Event,
		"distinct_id": event.DistinctID,
		"properties":  c.enrichProperties(&cfg, event.Properties),
	}
	if event.Timestamp != "" {
		payload["timestamp"] = event.Timestamp
	}
	_, err = c.postJSON(ctx, host+"/capture/", payload)
	return err
}

// Batch sends up to 1,000 events in one POST /batch/ request. No-ops cleanly when disabled or empty.
func (c *Client) Batch(ctx context.Context, events []CaptureEvent) error {
	cfg := c.Config()
	if !cfg.Enabled || len(events) == 0 {
		return nil
	}
	if len(events) > MaxBatchEvents {
		return wrapError(ErrInvalidRequest, fmt.Sprintf("PostHog batch cannot exceed %d events", MaxBatchEvents), nil)
	}
	for _, ev := range events {
		if err := validateEvent(ev); err != nil {
			return err
		}
	}
	host, apiKey, err := c.ready(&cfg)
	if err != nil {
		return err
	}

	batch := make([]map[string]any, len(events))
	for i, ev := range events {
		item := map[string]any{
			"event":       ev.Event,
			"distinct_id": ev.DistinctID,
			"properties":  c.enrichProperties(&cfg, ev.Properties),
		}
		if ev.Timestamp != "" {
			item["timestamp"] = ev.Timestamp
		}
		batch[i] = item
	}
	_, err = c.postJSON(ctx, host+"/batch/", map[string]any{
		"api_key": apiKey,
		"batch":   batch,
	})
	return err
}

// Identify sends a $identify event linking an optional anonymous $anon_distinct_id (and optional
// $device_id inside setProps or via IdentifyWithDevice).
func (c *Client) Identify(ctx context.Context, distinctID, anonDistinctID string, setProps, setOnceProps map[string]any) error {
	ev := NewEvent("$identify", distinctID).
		SetPersonProps(setProps).
		SetOncePersonProps(setOnceProps)
	if anon := strings.TrimSpace(anonDistinctID); anon != "" {
		ev = ev.Prop("$anon_distinct_id", anon)
	}
	return c.Capture(ctx, ev)
}

// IdentifyWithDevice sends a $identify event stitching both $anon_distinct_id and $device_id.
func (c *Client) IdentifyWithDevice(ctx context.Context, distinctID, anonDistinctID, deviceID string, setProps, setOnceProps map[string]any) error {
	ev := NewEvent("$identify", distinctID).
		SetPersonProps(setProps).
		SetOncePersonProps(setOnceProps).
		DeviceID(deviceID)
	if anon := strings.TrimSpace(anonDistinctID); anon != "" {
		ev = ev.Prop("$anon_distinct_id", anon)
	}
	return c.Capture(ctx, ev)
}

// Alias creates an alias linking alias to distinctID ($create_alias).
func (c *Client) Alias(ctx context.Context, distinctID, alias string) error {
	trimmed := strings.TrimSpace(alias)
	if trimmed == "" {
		return wrapError(ErrInvalidRequest, "`alias` must not be empty", nil)
	}
	ev := NewEvent("$create_alias", distinctID).Prop("alias", trimmed)
	return c.Capture(ctx, ev)
}

// GroupIdentify identifies a PostHog group with $group_set properties ($groupidentify).
func (c *Client) GroupIdentify(ctx context.Context, groupType, groupKey string, props map[string]any) error {
	gt := strings.TrimSpace(groupType)
	gk := strings.TrimSpace(groupKey)
	if gt == "" || gk == "" {
		return wrapError(ErrInvalidRequest, "`groupType` and `groupKey` must not be empty", nil)
	}
	ev := NewEvent("$groupidentify", "$"+gt+"_"+gk).
		Prop("$group_type", gt).
		Prop("$group_key", gk).
		Prop("$group_set", props)
	return c.Capture(ctx, ev)
}

// CaptureException records a server-side $exception event when Enabled and CaptureExceptions are true.
func (c *Client) CaptureException(ctx context.Context, distinctID, exceptionType, message string, extra map[string]any) error {
	cfg := c.Config()
	if !cfg.Enabled || !cfg.CaptureExceptions {
		return nil
	}
	ev := NewEvent("$exception", distinctID).
		Prop("$exception_type", exceptionType).
		Prop("$exception_message", message).
		Prop("$exception_list", []map[string]any{{
			"type":  exceptionType,
			"value": message,
			"mechanism": map[string]any{
				"handled": true,
				"type":    "generic",
			},
		}})
	for k, v := range extra {
		ev = ev.Prop(k, v)
	}
	return c.Capture(ctx, ev)
}

// EvaluateFlags evaluates PostHog feature flags via POST /decide/?v=3 with deterministic TTL caching.
func (c *Client) EvaluateFlags(ctx context.Context, distinctID string, groups map[string]string, personProps map[string]any) (*FeatureFlagsResponse, error) {
	cfg := c.Config()
	if !cfg.Enabled {
		return &FeatureFlagsResponse{}, nil
	}
	trimmedID := strings.TrimSpace(distinctID)
	if trimmedID == "" {
		return nil, wrapError(ErrInvalidRequest, "`distinctID` must not be empty", nil)
	}
	host, apiKey, err := c.ready(&cfg)
	if err != nil {
		return nil, err
	}

	ttl := cfg.EffectiveFlagCacheTTL()
	cacheKey, err := flagsCacheKey(host, apiKey, trimmedID, groups, personProps)
	if err != nil {
		return nil, wrapError(ErrInvalidRequest, "failed to encode feature flag inputs", err)
	}

	if ttl > 0 {
		if cached, ok := c.getCachedFlags(ctx, cacheKey); ok {
			return &cached, nil
		}
	}

	body := map[string]any{
		"api_key":     apiKey,
		"distinct_id": trimmedID,
	}
	if len(groups) > 0 {
		body["groups"] = groups
	}
	if len(personProps) > 0 {
		body["person_properties"] = personProps
	}

	raw, err := c.postJSON(ctx, host+"/decide/?v=3", body)
	if err != nil {
		return nil, err
	}
	var parsed FeatureFlagsResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, wrapError(ErrAPI, "invalid PostHog /decide response", err)
	}
	if ttl > 0 {
		c.putCachedFlags(ctx, cacheKey, parsed, ttl)
	}
	return &parsed, nil
}

// GetAllFlags returns all evaluated feature flags and payloads for distinctID.
func (c *Client) GetAllFlags(ctx context.Context, distinctID string) (*FeatureFlagsResponse, error) {
	return c.EvaluateFlags(ctx, distinctID, nil, nil)
}

// IsFeatureEnabled reports whether flagKey is enabled for distinctID.
func (c *Client) IsFeatureEnabled(ctx context.Context, flagKey, distinctID string) (bool, error) {
	flags, err := c.EvaluateFlags(ctx, distinctID, nil, nil)
	if err != nil {
		return false, err
	}
	return flags.IsEnabled(flagKey), nil
}

func (c *Client) getCachedFlags(ctx context.Context, key string) (FeatureFlagsResponse, bool) {
	if hasLaravelCache(ctx) {
		if v, ok, err := cache.Get[FeatureFlagsResponse](ctx, key); err == nil && ok {
			return cloneFlagsResp(v), true
		}
	}
	c.mu.RLock()
	now := c.nowFn()
	c.mu.RUnlock()

	c.flagMu.RLock()
	item, ok := c.flagCache[key]
	c.flagMu.RUnlock()
	if !ok {
		return FeatureFlagsResponse{}, false
	}
	if now.Before(item.expiresAt) {
		return cloneFlagsResp(item.resp), true
	}
	c.flagMu.Lock()
	if cur, exists := c.flagCache[key]; exists && !now.Before(cur.expiresAt) {
		delete(c.flagCache, key)
	}
	c.flagMu.Unlock()
	return FeatureFlagsResponse{}, false
}

func (c *Client) putCachedFlags(ctx context.Context, key string, resp FeatureFlagsResponse, ttl time.Duration) {
	cloned := cloneFlagsResp(resp)
	if hasLaravelCache(ctx) {
		_ = cache.Put(ctx, key, cloned, ttl)
	}
	c.mu.RLock()
	now := c.nowFn()
	c.mu.RUnlock()

	c.flagMu.Lock()
	if c.flagCache == nil {
		c.flagCache = make(map[string]flagCacheItem)
	}
	if _, exists := c.flagCache[key]; !exists && len(c.flagCache) >= maxFlagCacheEntries {
		var oldestKey string
		var oldestExp time.Time
		for k, it := range c.flagCache {
			if !now.Before(it.expiresAt) {
				delete(c.flagCache, k)
			} else if oldestKey == "" || it.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = it.expiresAt
			}
		}
		if len(c.flagCache) >= maxFlagCacheEntries && oldestKey != "" {
			delete(c.flagCache, oldestKey)
		}
	}
	c.flagCache[key] = flagCacheItem{resp: cloned, expiresAt: now.Add(ttl)}
	c.flagMu.Unlock()
}

func cloneFlagsResp(in FeatureFlagsResponse) FeatureFlagsResponse {
	out := FeatureFlagsResponse{ErrorsWhileComputingFlags: in.ErrorsWhileComputingFlags}
	if in.FeatureFlags != nil {
		out.FeatureFlags = cloneAnyMap(in.FeatureFlags)
	}
	if in.FeatureFlagPayloads != nil {
		out.FeatureFlagPayloads = cloneAnyMap(in.FeatureFlagPayloads)
	}
	return out
}

func cloneAnyMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = cloneJSONValue(v)
	}
	return out
}

func cloneJSONValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return cloneAnyMap(tv)
	case []any:
		cp := make([]any, len(tv))
		for i, elem := range tv {
			cp[i] = cloneJSONValue(elem)
		}
		return cp
	default:
		return v
	}
}

func (c *Client) enrichProperties(cfg *Config, input map[string]any) map[string]any {
	props := make(map[string]any, len(input)+3)
	maps.Copy(props, input)
	if _, ok := props["$lib"]; !ok {
		props["$lib"] = libName
	}
	if _, ok := props["$lib_version"]; !ok {
		props["$lib_version"] = libVersion
	}
	if appName := cfg.NormalizedAppName(); appName != "" {
		if _, ok := props["app"]; !ok {
			props["app"] = appName
		}
	}
	return props
}

func (c *Client) ready(cfg *Config) (host, apiKey string, err error) {
	apiKey, err = cfg.ValidatedAPIKey()
	if err != nil {
		return "", "", err
	}
	host, err = cfg.ValidatedHost()
	if err != nil {
		return "", "", err
	}
	return host, apiKey, nil
}

func (c *Client) postJSON(ctx context.Context, endpoint string, payload any) ([]byte, error) {
	encoded, err := json.Marshal(payload)
	if err != nil {
		return nil, wrapError(ErrInvalidRequest, "failed to serialize payload", err)
	}
	c.mu.RLock()
	httpClient := c.httpClient
	c.mu.RUnlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(encoded))
	if err != nil {
		return nil, wrapError(ErrHTTP, err.Error(), err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, wrapError(ErrHTTP, err.Error(), err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBody+1))
	if err != nil {
		return nil, wrapError(ErrHTTP, err.Error(), err)
	}
	if len(body) > maxResponseBody {
		return nil, wrapError(ErrAPI, "PostHog API response exceeds maximum allowed size", nil)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &Error{
			Status:         http.StatusBadGateway,
			Code:           ErrAPI.Code,
			Message:        fmt.Sprintf("PostHog API returned HTTP %d: %s", resp.StatusCode, truncateBody(string(body))),
			UpstreamStatus: resp.StatusCode,
		}
	}
	return body, nil
}

func validateEvent(event CaptureEvent) error {
	if strings.TrimSpace(event.Event) == "" {
		return wrapError(ErrInvalidRequest, "`event` name must not be empty", nil)
	}
	if strings.TrimSpace(event.DistinctID) == "" {
		return wrapError(ErrInvalidRequest, "`distinct_id` must not be empty", nil)
	}
	return nil
}

func flagsCacheKey(host, apiKey, distinctID string, groups map[string]string, personProps map[string]any) (string, error) {
	keyInput := struct {
		Host        string            `json:"host"`
		APIKey      string            `json:"apiKey"`
		DistinctID  string            `json:"distinctId"`
		Groups      map[string]string `json:"groups,omitempty"`
		PersonProps map[string]any    `json:"personProps,omitempty"`
	}{
		Host:        host,
		APIKey:      apiKey,
		DistinctID:  distinctID,
		Groups:      groups,
		PersonProps: personProps,
	}
	encoded, err := json.Marshal(keyInput)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return "posthog:flags:v2:" + hex.EncodeToString(sum[:16]), nil
}

func sanitizeDeviceID(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) == 0 || len(trimmed) > maxDeviceIDLen {
		return "", false
	}
	for i := 0; i < len(trimmed); i++ {
		b := trimmed[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.') {
			return "", false
		}
	}
	return trimmed, true
}

func truncateBody(body string) string {
	const limit = 240
	trimmed := strings.TrimSpace(body)
	runes := []rune(trimmed)
	if len(runes) <= limit {
		return trimmed
	}
	return string(runes[:limit]) + "…"
}

func hasLaravelCache(ctx context.Context) (ok bool) {
	if ctx == nil {
		return false
	}
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	return cache.From(ctx) != nil
}
