package posthog_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/crypt"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-posthog"
)

func newTestApp(t testing.TB, envVars map[string]string, opts laravel.Options) *laravel.App {
	t.Helper()
	vars := map[string]string{
		"APP_ENV":              "testing",
		"APP_DEBUG":            "true",
		"APP_KEY":              crypt.GenerateKey(crypt.AES256CBC),
		"APP_URL":              "http://localhost",
		"CACHE_STORE":          "memory",
		"SESSION_DRIVER":       "memory",
		"QUEUE_CONNECTION":     "sync",
		"OTEL_SDK_DISABLED":    "true",
		"BROADCAST_CONNECTION": "discard",
		"FEATURE_STORE":        "memory",
		"MAIL_MAILER":          "log",
	}
	for k, v := range envVars {
		vars[k] = v
	}
	env := config.NewEnv(vars)
	opts.Env = env
	opts.Config = config.FromEnv(env)
	app, err := laravel.New(opts)
	if err != nil {
		t.Fatalf("laravel.New: %v", err)
	}
	t.Cleanup(func() { _ = app.Close() })
	return app
}

func TestConfigValidationRedactionAndConsentAwareClientConfig(t *testing.T) {
	t.Parallel()

	cfg := posthog.EnabledConfig("phc_secret_key_123", "https://eu.i.posthog.com")
	cfg.PersonalAPIKey = "phx_personal_secret"
	cfg.RespectConsent = true
	cfg.ProxyEnabled = true
	cfg.ProxyPath = "/ingest"

	if strings.Contains(cfg.String(), "phc_secret_key_123") || strings.Contains(cfg.String(), "phx_personal_secret") {
		t.Fatalf("Config.String leaked secrets: %s", cfg.String())
	}

	client := posthog.NewClient(cfg)

	// Without explicit analytics consent -> disabled.
	noConsent := false
	if cc := client.ClientConfig(nil); cc.Enabled || !cc.RespectConsent || cc.APIKey != "" {
		t.Fatalf("nil consent must disable client config: %+v", cc)
	}
	if cc := client.ClientConfig(&noConsent); cc.Enabled {
		t.Fatalf("false consent must disable client config: %+v", cc)
	}

	// With consent -> enabled and points APIHost to ProxyPath!
	yesConsent := true
	cc := client.ClientConfig(&yesConsent)
	if !cc.Enabled || cc.APIKey != "phc_secret_key_123" || cc.APIHost != "/ingest" {
		t.Fatalf("consented client config mismatch: %+v", cc)
	}

	// Non-loopback http:// rejected.
	badHost := posthog.EnabledConfig("phc_ok", "http://posthog.example.com")
	badHost.AllowInsecureHost = true
	if _, err := badHost.ValidatedHost(); !errors.Is(err, posthog.ErrInvalidConfig) {
		t.Fatalf("non-loopback http must fail: %v", err)
	}
}

func TestCaptureBatchExceptionIdentifyAliasDeviceIDAndCachedFlags(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var captured []map[string]any
	var decideCalls atomic.Int32

	phServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/capture/", "/batch/":
			mu.Lock()
			captured = append(captured, body)
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":1}`))
		case "/decide/":
			decideCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"featureFlags": map[string]any{
					"new-checkout": true,
					"pricing-exp":  "variant-b",
					"off-flag":     false,
				},
				"featureFlagPayloads": map[string]any{
					"pricing-exp": map[string]any{"discount": 20},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer phServer.Close()

	cfg := posthog.EnabledConfig("phc_test_key", phServer.URL)
	cfg.AllowInsecureHost = true
	cfg.AppName = "flavors.design"
	cfg.HTTPClient = phServer.Client()
	client := posthog.NewClient(cfg)

	ctx := context.Background()

	// Device ID extraction from cookie & header.
	cookieJSON := url.QueryEscape(`{"$device_id":"dev_abc-123","distinct_id":"anon_1"}`)
	httpReq := httptest.NewRequest(http.MethodGet, "/", nil)
	httpReq.AddCookie(&http.Cookie{Name: "ph_phc_test_key_posthog", Value: cookieJSON})
	if devID, ok := client.ExtractDeviceID(web.NewRequest(httpReq)); !ok || devID != "dev_abc-123" {
		t.Fatalf("ExtractDeviceID from cookie got (%q, %v)", devID, ok)
	}
	httpReq.Header.Set("X-PostHog-Device-Id", "hdr_dev_99")
	if devID, ok := client.ExtractDeviceID(web.NewRequest(httpReq)); !ok || devID != "hdr_dev_99" {
		t.Fatalf("ExtractDeviceID header precedence got (%q, %v)", devID, ok)
	}

	// Capture, Batch, IdentifyWithDevice, Alias, CaptureException.
	if err := client.Capture(ctx, posthog.NewEvent("signup", "usr_1").DeviceID("dev_abc-123").Prop("plan", "pro")); err != nil {
		t.Fatalf("Capture: %v", err)
	}
	if err := client.Batch(ctx, []posthog.CaptureEvent{
		posthog.NewEvent("ev1", "usr_1"),
		posthog.NewEvent("ev2", "usr_1"),
	}); err != nil {
		t.Fatalf("Batch: %v", err)
	}
	if err := client.IdentifyWithDevice(ctx, "usr_1", "anon_1", "dev_abc-123", map[string]any{"email": "a@b.com"}, nil); err != nil {
		t.Fatalf("IdentifyWithDevice: %v", err)
	}
	if err := client.Alias(ctx, "usr_1", "legacy_1"); err != nil {
		t.Fatalf("Alias: %v", err)
	}
	if err := client.CaptureException(ctx, "usr_1", "BillingError", "payment failed", map[string]any{"order_id": "ord_1"}); err != nil {
		t.Fatalf("CaptureException: %v", err)
	}

	mu.Lock()
	if len(captured) != 5 {
		t.Fatalf("expected 5 upstream capture/batch calls, got %d", len(captured))
	}
	firstProps := captured[0]["properties"].(map[string]any)
	if firstProps["app"] != "flavors.design" || firstProps["$device_id"] != "dev_abc-123" {
		t.Fatalf("enrichment missing: %v", firstProps)
	}
	idProps := captured[2]["properties"].(map[string]any)
	if captured[2]["event"] != "$identify" || idProps["$anon_distinct_id"] != "anon_1" || idProps["$device_id"] != "dev_abc-123" {
		t.Fatalf("identify mismatch: %v", captured[2])
	}
	mu.Unlock()

	// Feature flags + TTL cache deduplication.
	enabled, err := client.IsFeatureEnabled(ctx, "new-checkout", "usr_1")
	if err != nil || !enabled {
		t.Fatalf("IsFeatureEnabled got (%v, %v)", enabled, err)
	}
	all, err := client.GetAllFlags(ctx, "usr_1")
	if err != nil || !all.IsEnabled("pricing-exp") || all.IsEnabled("off-flag") {
		t.Fatalf("GetAllFlags mismatch: %+v err=%v", all, err)
	}
	if variant, ok := all.Variant("pricing-exp"); !ok || variant != "variant-b" {
		t.Fatalf("variant got (%q, %v)", variant, ok)
	}
	if decideCalls.Load() != 1 {
		t.Fatalf("expected 1 /decide call due to caching, got %d", decideCalls.Load())
	}
}

func TestLaravelReverseProxyAllowlistAndCredentialStripping(t *testing.T) {
	t.Parallel()

	var sawCookie string
	var sawAuth string
	var sawPath string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie = r.Header.Get("Cookie")
		sawAuth = r.Header.Get("Authorization")
		sawPath = r.URL.RequestURI()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"proxied":true}`))
	}))
	defer upstream.Close()

	// 1. Proxy disabled by default -> 404.
	appDisabled := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED": "true",
		"POSTHOG_API_KEY": "phc_test",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New()},
	})
	recOff := httptest.NewRecorder()
	appDisabled.ServeHTTP(recOff, httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{}`)))
	if recOff.Code != http.StatusNotFound {
		t.Fatalf("disabled proxy status=%d, want 404", recOff.Code)
	}

	// 2. Proxy enabled -> forwards allowlisted paths, strips Cookie & Authorization, blocks SSRF paths!
	appEnabled := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_PROXY_ENABLED":       "true",
		"POSTHOG_API_KEY":             "phc_test",
		"POSTHOG_HOST":                upstream.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = upstream.Client()
		})},
	})

	req := httptest.NewRequest(http.MethodPost, "/ingest/decide/?v=3", bytes.NewBufferString(`{"api_key":"phc_test"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cookie", "laravel_session=super_secret_session")
	req.Header.Set("Authorization", "Bearer top_secret_jwt")
	rec := httptest.NewRecorder()
	appEnabled.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"proxied":true`) {
		t.Fatalf("proxy forward failed: code=%d body=%s", rec.Code, rec.Body.String())
	}
	if sawCookie != "" || sawAuth != "" {
		t.Fatalf("proxy leaked credentials: cookie=%q auth=%q", sawCookie, sawAuth)
	}
	if sawPath != "/decide/?v=3" {
		t.Fatalf("unexpected upstream path: %q", sawPath)
	}

	// Non-allowlisted / traversal paths blocked with 404!
	for _, blocked := range []string{
		"/ingest/api/projects/1/",
		"/ingest/admin",
		"/ingest/static/%2e%2e/secret",
	} {
		rBad := httptest.NewRecorder()
		appEnabled.ServeHTTP(rBad, httptest.NewRequest(http.MethodGet, blocked, nil))
		if rBad.Code != http.StatusNotFound {
			t.Errorf("expected 404 for blocked proxy path %q, got %d", blocked, rBad.Code)
		}
	}
}

func TestProxyForwardsUserAgentClientIPAndDropsBots(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var upstreamHits int
	var lastUA, lastLang, lastXFF, lastRealIP string

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHits++
		lastUA = r.Header.Get("User-Agent")
		lastLang = r.Header.Get("Accept-Language")
		lastXFF = r.Header.Get("X-Forwarded-For")
		lastRealIP = r.Header.Get("X-Real-IP")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer upstream.Close()

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_PROXY_ENABLED":       "true",
		"POSTHOG_API_KEY":             "phc_test",
		"POSTHOG_HOST":                upstream.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_TRUSTED_PROXY_CIDRS": "192.0.2.1/32,10.0.0.0/8",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = upstream.Client()
		})},
	})

	// 1. Human request from trusted proxy forwards UA, Accept-Language, and prefers CF-Connecting-IP over XFF.
	humanReq := httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{"event":"$pageview"}`))
	humanReq.RemoteAddr = "192.0.2.1:54321"
	humanReq.Header.Set("Content-Type", "application/json")
	humanReq.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0 Safari/537.36")
	humanReq.Header.Set("Accept-Language", "en-US,en;q=0.9")
	humanReq.Header.Set("CF-Connecting-IP", "198.51.100.77")
	humanReq.Header.Set("X-Forwarded-For", "10.0.0.5")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, humanReq)

	if rec.Code != http.StatusOK {
		t.Fatalf("human capture status=%d, want 200", rec.Code)
	}
	mu.Lock()
	if upstreamHits != 1 || !strings.Contains(lastUA, "Chrome/131") || lastLang != "en-US,en;q=0.9" || lastXFF != "198.51.100.77" || lastRealIP != "198.51.100.77" {
		t.Fatalf("unexpected forwarded headers: hits=%d ua=%q lang=%q xff=%q realip=%q", upstreamHits, lastUA, lastLang, lastXFF, lastRealIP)
	}
	mu.Unlock()

	// 2. Explicit bot/crawler UAs are dropped before reaching PostHog upstream!
	for _, botUA := range []string{
		"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
		"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36",
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
		"curl/8.7.1",
	} {
		botReq := httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{"event":"$pageview"}`))
		botReq.Header.Set("Content-Type", "application/json")
		botReq.Header.Set("User-Agent", botUA)
		botRec := httptest.NewRecorder()
		app.ServeHTTP(botRec, botReq)
		if botRec.Code != http.StatusOK || botRec.Header().Get("X-PostHog-Proxy") != "bot-filtered" {
			t.Fatalf("expected bot-filtered 200 for %q, got %d hdr=%q", botUA, botRec.Code, botRec.Header().Get("X-PostHog-Proxy"))
		}
	}
	mu.Lock()
	if upstreamHits != 1 {
		t.Fatalf("bot captures leaked upstream: hits=%d, want 1", upstreamHits)
	}
	mu.Unlock()
}

func TestSecurityRegressionsFlagCacheIsolationDeepCloneProxyOverflowAndImmutableBuilder(t *testing.T) {
	t.Parallel()

	// 1. Flag cache isolates projects (apiKey), avoids group delimiter collisions, deep-clones nested payloads, and evicts expired entries.
	var decideCalls atomic.Int32
	phServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var reqBody map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqBody)
		if r.URL.Path == "/decide/" {
			decideCalls.Add(1)
			apiKey, _ := reqBody["api_key"].(string)
			groups, _ := reqBody["groups"].(map[string]any)
			groupCount := len(groups)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"featureFlags": map[string]any{
					"project": apiKey,
				},
				"featureFlagPayloads": map[string]any{
					"pricing": map[string]any{"discount": 20, "groupCount": groupCount},
				},
			})
			return
		}
		if r.URL.Path == "/static/huge.js" {
			w.Header().Set("Content-Type", "application/javascript")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bytes.Repeat([]byte("a"), posthog.MaxProxyBodyBytes+10))
			return
		}
		http.NotFound(w, r)
	}))
	defer phServer.Close()

	app := newTestApp(t, nil, laravel.Options{})
	appCtx := app.Context(context.Background())

	nowMu := sync.Mutex{}
	now := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	cfgA := posthog.EnabledConfig("phc_project_A", phServer.URL)
	cfgA.AllowInsecureHost = true
	cfgA.HTTPClient = phServer.Client()
	cfgA.Now = clock
	clientA := posthog.NewClient(cfgA)

	cfgB := posthog.EnabledConfig("phc_project_B", phServer.URL)
	cfgB.AllowInsecureHost = true
	cfgB.HTTPClient = phServer.Client()
	cfgB.Now = clock
	clientB := posthog.NewClient(cfgB)

	// Project A vs Project B sharing the same Laravel cache must NOT collide!
	flagsA, err := clientA.EvaluateFlags(appCtx, "user-1", nil, nil)
	if err != nil {
		t.Fatalf("clientA EvaluateFlags: %v", err)
	}
	flagsB, err := clientB.EvaluateFlags(appCtx, "user-1", nil, nil)
	if err != nil {
		t.Fatalf("clientB EvaluateFlags: %v", err)
	}
	if vA, _ := flagsA.Variant("project"); vA != "phc_project_A" {
		t.Fatalf("clientA got project %q", vA)
	}
	if vB, _ := flagsB.Variant("project"); vB != "phc_project_B" {
		t.Fatalf("clientB leaked project A cached flags: %q", vB)
	}

	// Group delimiter collision test: {"org":"acme;team=admin"} vs {"org":"acme","team":"admin"}.
	gA, err := clientA.EvaluateFlags(context.Background(), "user-g", map[string]string{"org": "acme;team=admin"}, nil)
	if err != nil {
		t.Fatalf("EvaluateFlags gA: %v", err)
	}
	gB, err := clientA.EvaluateFlags(context.Background(), "user-g", map[string]string{"org": "acme", "team": "admin"}, nil)
	if err != nil {
		t.Fatalf("EvaluateFlags gB: %v", err)
	}
	pA, _ := gA.Payload("pricing")
	pB, _ := gB.Payload("pricing")
	if pA.(map[string]any)["groupCount"] == pB.(map[string]any)["groupCount"] {
		t.Fatalf("group delimiter collision in flag cache: pA=%v pB=%v", pA, pB)
	}

	// Mutating nested payload map must NOT corrupt cached entries.
	first, _ := clientA.GetAllFlags(context.Background(), "user-mut")
	firstPayload, _ := first.Payload("pricing")
	firstPayload.(map[string]any)["discount"] = float64(999)
	second, _ := clientA.GetAllFlags(context.Background(), "user-mut")
	secondPayload, _ := second.Payload("pricing")
	if secondPayload.(map[string]any)["discount"] != float64(20) {
		t.Fatalf("cached nested payload mutated: got %v, want 20", secondPayload)
	}

	// 2. Proxy must reject upstream responses > MaxProxyBodyBytes with 502 instead of returning truncated 200.
	proxyApp := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_PROXY_ENABLED":       "true",
		"POSTHOG_API_KEY":             "phc_test",
		"POSTHOG_HOST":                phServer.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = phServer.Client()
		})},
	})
	recHuge := httptest.NewRecorder()
	proxyApp.ServeHTTP(recHuge, httptest.NewRequest(http.MethodGet, "/ingest/static/huge.js", nil))
	if recHuge.Code != http.StatusBadGateway {
		t.Fatalf("oversized upstream proxy response = %d, want 502", recHuge.Code)
	}

	// 3. Invalid ProxyPath when ProxyEnabled=true must fail closed in ClientConfig and fail Register.
	badProxyCfg := posthog.EnabledConfig("phc_test", phServer.URL)
	badProxyCfg.AllowInsecureHost = true
	badProxyCfg.ProxyEnabled = true
	badProxyCfg.ProxyPath = "ingest" // missing leading slash
	badClient := posthog.NewClient(badProxyCfg)
	if cc := badClient.ClientConfig(nil); cc.Enabled {
		t.Fatalf("expected invalid ProxyPath with ProxyEnabled=true to fail closed, got %+v", cc)
	}

	// 4. CaptureEvent.Prop and Group must not mutate the receiver's maps.
	base := posthog.NewEvent("purchase", "u1").Prop("currency", "USD").Group("org", "acme")
	evA := base.Prop("plan", "pro").Group("team", "alpha")
	evB := base.Prop("plan", "free").Group("team", "beta")
	if base.Properties["plan"] != nil {
		t.Fatalf("base event mutated by Prop: %v", base.Properties)
	}
	if evA.Properties["plan"] != "pro" || evB.Properties["plan"] != "free" {
		t.Fatalf("derived events aliased Properties: evA=%v evB=%v", evA.Properties, evB.Properties)
	}
	if base.Properties["$groups"].(map[string]any)["team"] != nil {
		t.Fatalf("base $groups mutated by Group: %v", base.Properties["$groups"])
	}
	if evA.Properties["$groups"].(map[string]any)["team"] != "alpha" || evB.Properties["$groups"].(map[string]any)["team"] != "beta" {
		t.Fatalf("derived events aliased $groups: evA=%v evB=%v", evA.Properties["$groups"], evB.Properties["$groups"])
	}
}

func TestProxyTrustedCIDRsRightToLeftXFFBogonsWhatsAppAndNoRedirectSSRF(t *testing.T) {
	t.Parallel()

	var secretHits atomic.Int32
	secretInternal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		secretHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"secret":"leaked"}`))
	}))
	defer secretInternal.Close()

	var mu sync.Mutex
	var lastXFF, lastRealIP string
	var upstreamHits atomic.Int32

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/static/redirect") {
			http.Redirect(w, r, secretInternal.URL+"/metadata", http.StatusFound)
			return
		}
		upstreamHits.Add(1)
		mu.Lock()
		lastXFF = r.Header.Get("X-Forwarded-For")
		lastRealIP = r.Header.Get("X-Real-IP")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer upstream.Close()

	// 1. Default config (empty TrustedProxyCIDRs) fails closed to r.RemoteAddr!
	appDefault := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_PROXY_ENABLED":       "true",
		"POSTHOG_API_KEY":             "phc_test",
		"POSTHOG_HOST":                upstream.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = upstream.Client()
		})},
	})

	spoofReq := httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{"event":"$pageview"}`))
	spoofReq.RemoteAddr = "198.51.100.10:44444"
	spoofReq.Header.Set("CF-Connecting-IP", "203.0.113.99")
	spoofReq.Header.Set("True-Client-IP", "203.0.113.98")
	spoofReq.Header.Set("X-Forwarded-For", "203.0.113.97")
	spoofReq.Header.Set("X-Real-IP", "203.0.113.96")
	rec := httptest.NewRecorder()
	appDefault.ServeHTTP(rec, spoofReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("default proxy status=%d", rec.Code)
	}
	mu.Lock()
	if lastXFF != "198.51.100.10" || lastRealIP != "198.51.100.10" {
		t.Fatalf("empty TrustedProxyCIDRs trusted spoofed headers: xff=%q realip=%q", lastXFF, lastRealIP)
	}
	mu.Unlock()

	// 2. TrustedProxyCIDRs walks XFF right-to-left past trusted proxies and rejects bogons/private IPs.
	appTrusted := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_PROXY_ENABLED":       "true",
		"POSTHOG_API_KEY":             "phc_test",
		"POSTHOG_HOST":                upstream.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_TRUSTED_PROXY_CIDRS": "10.0.0.2/32, 172.16.0.9/32",
	}, laravel.Options{
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.TrustedProxies = []string{"10.0.0.2/32", "172.16.0.9/32"}
		},
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = upstream.Client()
		})},
	})

	// Left entry is spoofed by attacker; rightmost non-proxy entry (203.0.113.55) must win.
	xffReq := httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{"event":"$pageview"}`))
	xffReq.RemoteAddr = "10.0.0.2:12345"
	xffReq.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.55, 172.16.0.9")
	rec = httptest.NewRecorder()
	appTrusted.ServeHTTP(rec, xffReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("trusted XFF status=%d", rec.Code)
	}
	mu.Lock()
	if lastXFF != "203.0.113.55" || lastRealIP != "203.0.113.55" {
		t.Fatalf("right-to-left XFF got xff=%q realip=%q, want 203.0.113.55", lastXFF, lastRealIP)
	}
	mu.Unlock()

	// Private/loopback/bogon client IP in forwarded headers must be rejected (and must not walk left past bogon).
	for _, bogon := range []string{"127.0.0.1", "10.1.2.3", "192.168.1.50", "169.254.169.254", "100.64.0.5", "fc00::1", "198.18.0.1"} {
		bogonReq := httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{"event":"$pageview"}`))
		bogonReq.RemoteAddr = "10.0.0.2:12345"
		bogonReq.Header.Set("CF-Connecting-IP", bogon)
		bogonReq.Header.Set("X-Forwarded-For", "203.0.113.77, "+bogon+", 172.16.0.9")
		bogonReq.Header.Set("X-Real-IP", bogon)
		rec = httptest.NewRecorder()
		appTrusted.ServeHTTP(rec, bogonReq)
		if rec.Code != http.StatusOK {
			t.Fatalf("bogon %q status=%d", bogon, rec.Code)
		}
		mu.Lock()
		if lastXFF != "" || lastRealIP != "" {
			t.Fatalf("bogon forwarded IP %q leaked upstream: xff=%q realip=%q", bogon, lastXFF, lastRealIP)
		}
		mu.Unlock()
	}

	// 3. Real WhatsApp in-app browser UA is NOT classified as a bot and reaches upstream.
	whatsappUA := "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 WhatsApp/2.24.12.78"
	if posthog.IsBotUserAgent(whatsappUA) {
		t.Fatalf("real WhatsApp in-app browser UA should NOT be treated as bot")
	}
	beforeHits := upstreamHits.Load()
	waReq := httptest.NewRequest(http.MethodPost, "/ingest/capture/", strings.NewReader(`{"event":"$pageview"}`))
	waReq.Header.Set("User-Agent", whatsappUA)
	waRec := httptest.NewRecorder()
	appDefault.ServeHTTP(waRec, waReq)
	if waRec.Code != http.StatusOK || waRec.Header().Get("X-PostHog-Proxy") == "bot-filtered" || upstreamHits.Load() != beforeHits+1 {
		t.Fatalf("WhatsApp in-app browser request was wrongly dropped: code=%d hdr=%q hits=%d", waRec.Code, waRec.Header().Get("X-PostHog-Proxy"), upstreamHits.Load())
	}

	// 4. Upstream 3xx redirect must NEVER be followed (prevents SSRF pivot).
	redirRec := httptest.NewRecorder()
	appDefault.ServeHTTP(redirRec, httptest.NewRequest(http.MethodGet, "/ingest/static/redirect", nil))
	if redirRec.Code != http.StatusFound {
		t.Fatalf("expected 302 passed through without following redirect, got %d", redirRec.Code)
	}
	if secretHits.Load() != 0 {
		t.Fatalf("proxy followed upstream 3xx redirect to internal server! hits=%d", secretHits.Load())
	}
}

func TestEvaluateFlagsRejectsErrorsAndIncompleteResponsesWithoutCaching(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name      string
		firstBody string
		wantErr   bool
	}{
		{name: "null response", firstBody: `null`, wantErr: true},
		{name: "empty object missing featureFlags", firstBody: `{}`, wantErr: true},
		{name: "errorsWhileComputingFlags true", firstBody: `{"errorsWhileComputingFlags":true,"featureFlags":{}}`, wantErr: true},
		{name: "valid empty featureFlags map", firstBody: `{"featureFlags":{}}`, wantErr: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				w.Header().Set("Content-Type", "application/json")
				if n == 1 {
					_, _ = w.Write([]byte(tc.firstBody))
					return
				}
				_, _ = w.Write([]byte(`{"featureFlags":{"recovered":true}}`))
			}))
			defer srv.Close()

			cfg := posthog.EnabledConfig("phc_test_flags_validation", srv.URL)
			cfg.AllowInsecureHost = true
			cfg.FlagCacheTTLSecs = 60
			cfg.HTTPClient = srv.Client()
			client := posthog.NewClient(cfg)

			first, err := client.GetAllFlags(context.Background(), "user_1")
			if tc.wantErr {
				if !errors.Is(err, posthog.ErrAPI) {
					t.Fatalf("expected ErrAPI on invalid response %q, got resp=%+v err=%v", tc.firstBody, first, err)
				}
				second, err := client.GetAllFlags(context.Background(), "user_1")
				if err != nil {
					t.Fatalf("expected second call to recover from upstream, got err=%v", err)
				}
				if !second.IsEnabled("recovered") {
					t.Fatalf("expected recovered=true, got %+v", second)
				}
				if calls.Load() != 2 {
					t.Fatalf("expected 2 upstream calls (invalid response must not be cached), got %d", calls.Load())
				}
				return
			}

			if err != nil {
				t.Fatalf("expected valid empty featureFlags to succeed, got err=%v", err)
			}
			if first.IsEnabled("any-flag") {
				t.Fatalf("expected empty map flag to be false")
			}
			second, err := client.GetAllFlags(context.Background(), "user_1")
			if err != nil || second.IsEnabled("recovered") {
				t.Fatalf("expected valid empty response to be cached, got resp=%+v err=%v", second, err)
			}
			if calls.Load() != 1 {
				t.Fatalf("expected 1 upstream call for cached valid empty map, got %d", calls.Load())
			}
		})
	}
}

func TestEvaluateFlagsCoalescesConcurrentCacheMisses(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})
	startedSame := make(chan struct{}, 1)
	var sameCalls atomic.Int32
	var otherCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		id, _ := body["distinct_id"].(string)
		if id == "shared-user" {
			if sameCalls.Add(1) == 1 {
				startedSame <- struct{}{}
			}
			<-release
		} else {
			otherCalls.Add(1)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"featureFlags":        map[string]any{"flag": id},
			"featureFlagPayloads": map[string]any{"meta": map[string]any{"owner": id}},
		})
	}))
	defer srv.Close()

	cfg := posthog.EnabledConfig("phc_test_singleflight", srv.URL)
	cfg.AllowInsecureHost = true
	cfg.FlagCacheTTLSecs = 60
	cfg.HTTPClient = srv.Client()
	client := posthog.NewClient(cfg)

	// Launch 100 concurrent callers with the same key plus 1 caller with a cancelled context.
	const n = 100
	var wg sync.WaitGroup
	results := make([]*posthog.FeatureFlagsResponse, n)
	errs := make([]error, n)

	for i := range n {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx], errs[idx] = client.GetAllFlags(context.Background(), "shared-user")
		}(i)
	}

	// Wait until the single upstream call is in flight.
	select {
	case <-startedSame:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for upstream /decide call")
	}

	// Verify another distinct key runs independently without waiting on shared-user.
	otherResp, err := client.GetAllFlags(context.Background(), "independent-user")
	if err != nil {
		t.Fatalf("independent key failed: %v", err)
	}
	if v, _ := otherResp.Variant("flag"); v != "independent-user" {
		t.Fatalf("independent key got %q", v)
	}
	if otherCalls.Load() != 1 {
		t.Fatalf("expected 1 upstream call for independent-user, got %d", otherCalls.Load())
	}

	// Verify a waiting caller honors its own context cancellation without aborting other waiters.
	cancelCtx, cancel := context.WithCancel(context.Background())
	cancelDone := make(chan error, 1)
	go func() {
		_, err := client.GetAllFlags(cancelCtx, "shared-user")
		cancelDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	cancel()
	select {
	case err := <-cancelDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("expected context.Canceled for cancelled waiter, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled waiter did not return promptly")
	}

	// Release the blocked upstream call and verify all 100 callers got isolated clones from 1 call.
	close(release)
	wg.Wait()

	if got := sameCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 upstream /decide call for 100 concurrent misses, got %d", got)
	}
	for i := range n {
		if errs[i] != nil {
			t.Fatalf("caller %d failed: %v", i, errs[i])
		}
		if v, _ := results[i].Variant("flag"); v != "shared-user" {
			t.Fatalf("caller %d got flag=%q", i, v)
		}
	}
	// Mutate caller 0's nested payload and verify caller 1 is unaffected.
	p0, _ := results[0].Payload("meta")
	p0.(map[string]any)["owner"] = "mutated"
	p1, _ := results[1].Payload("meta")
	if p1.(map[string]any)["owner"] != "shared-user" {
		t.Fatalf("singleflight callers shared mutable payload map: %+v", p1)
	}
}

func TestEvaluateFlagsSharedLaravelCacheHonorsDifferentClientTTLs(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"featureFlags": map[string]any{"generation": fmt.Sprintf("gen-%d", n)},
		})
	}))
	defer srv.Close()

	app := newTestApp(t, nil, laravel.Options{})
	appCtx := app.Context(context.Background())

	cfgLong := posthog.EnabledConfig("phc_shared_ttl", srv.URL)
	cfgLong.AllowInsecureHost = true
	cfgLong.FlagCacheTTLSecs = 60
	cfgLong.HTTPClient = srv.Client()
	clientLong := posthog.NewClient(cfgLong)

	cfgShort := posthog.EnabledConfig("phc_shared_ttl", srv.URL)
	cfgShort.AllowInsecureHost = true
	cfgShort.FlagCacheTTLSecs = 1
	cfgShort.HTTPClient = srv.Client()
	clientShort := posthog.NewClient(cfgShort)

	// Long-TTL client populates Laravel shared cache.
	rLong1, err := clientLong.GetAllFlags(appCtx, "same-user")
	if err != nil {
		t.Fatalf("clientLong 1: %v", err)
	}
	if v, _ := rLong1.Variant("generation"); v != "gen-1" {
		t.Fatalf("rLong1 got %q, want gen-1", v)
	}

	// Short-TTL client must NOT reuse the 60s-TTL client's cached entry.
	rShort1, err := clientShort.GetAllFlags(appCtx, "same-user")
	if err != nil {
		t.Fatalf("clientShort 1: %v", err)
	}
	if v, _ := rShort1.Variant("generation"); v != "gen-2" {
		t.Fatalf("rShort1 reused long-TTL cache entry: got %q, want gen-2", v)
	}

	// Within 1s, short client hits its own cache.
	rShortCached, err := clientShort.GetAllFlags(appCtx, "same-user")
	if err != nil {
		t.Fatalf("clientShort cached: %v", err)
	}
	if v, _ := rShortCached.Variant("generation"); v != "gen-2" {
		t.Fatalf("rShortCached got %q, want gen-2", v)
	}

	// After 1s TTL elapses, short client refreshes while long client stays cached!
	time.Sleep(1100 * time.Millisecond)

	rShort2, err := clientShort.GetAllFlags(appCtx, "same-user")
	if err != nil {
		t.Fatalf("clientShort 2: %v", err)
	}
	if v, _ := rShort2.Variant("generation"); v != "gen-3" {
		t.Fatalf("rShort2 did not expire after 1s TTL: got %q, want gen-3", v)
	}
	rLong2, err := clientLong.GetAllFlags(appCtx, "same-user")
	if err != nil {
		t.Fatalf("clientLong 2: %v", err)
	}
	if v, _ := rLong2.Variant("generation"); v != "gen-1" {
		t.Fatalf("clientLong cache was clobbered by short-TTL client: got %q, want gen-1", v)
	}
}

func TestFlagCacheDeterministicExpirationAndEviction(t *testing.T) {
	t.Parallel()

	var decideCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := decideCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"featureFlags": map[string]any{"call": fmt.Sprintf("c-%d", n)},
		})
	}))
	defer srv.Close()

	var nowMu sync.Mutex
	now := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}

	cfg := posthog.EnabledConfig("phc_expiry_test", srv.URL)
	cfg.AllowInsecureHost = true
	cfg.FlagCacheTTLSecs = 60
	cfg.HTTPClient = srv.Client()
	cfg.Now = clock
	client := posthog.NewClient(cfg)

	ctx := context.Background()
	before := decideCalls.Load()
	if _, err := client.GetAllFlags(ctx, "expiry-user"); err != nil {
		t.Fatal(err)
	}

	nowMu.Lock()
	now = now.Add(59 * time.Second)
	nowMu.Unlock()

	if _, err := client.GetAllFlags(ctx, "expiry-user"); err != nil {
		t.Fatal(err)
	}
	if decideCalls.Load() != before+1 {
		t.Fatalf("cache expired too early: calls=%d, want %d", decideCalls.Load(), before+1)
	}

	nowMu.Lock()
	now = now.Add(time.Second)
	nowMu.Unlock()

	if _, err := client.GetAllFlags(ctx, "expiry-user"); err != nil {
		t.Fatal(err)
	}
	if decideCalls.Load() != before+2 {
		t.Fatalf("cache did not expire at TTL boundary: calls=%d, want %d", decideCalls.Load(), before+2)
	}

	// Capacity eviction with O(log N) heap using an in-memory RoundTripper (no socket churn).
	var fastCalls atomic.Int32
	fastCfg := posthog.EnabledConfig("phc_heap_evict", "https://us.i.posthog.com")
	fastCfg.FlagCacheTTLSecs = 60
	fastCfg.Now = clock
	fastCfg.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			fastCalls.Add(1)
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"featureFlags":{"ok":true}}`)),
			}, nil
		}),
	}
	fastClient := posthog.NewClient(fastCfg)

	// Insert earliest-expiring entry first, then advance 1ms per entry past capacity (10,000).
	if _, err := fastClient.GetAllFlags(ctx, "oldest-entry"); err != nil {
		t.Fatal(err)
	}
	nowMu.Lock()
	now = now.Add(time.Millisecond)
	nowMu.Unlock()

	for i := range 10_005 {
		if _, err := fastClient.GetAllFlags(ctx, fmt.Sprintf("u-%d", i)); err != nil {
			t.Fatal(err)
		}
		if i%1000 == 0 {
			nowMu.Lock()
			now = now.Add(time.Millisecond)
			nowMu.Unlock()
		}
	}

	// "oldest-entry" must have been evicted when capacity (10,000) was exceeded, while newest remains cached.
	callsBefore := fastCalls.Load()
	if _, err := fastClient.GetAllFlags(ctx, "u-10004"); err != nil {
		t.Fatal(err)
	}
	if fastCalls.Load() != callsBefore {
		t.Fatalf("newest entry was unexpectedly evicted")
	}
	if _, err := fastClient.GetAllFlags(ctx, "oldest-entry"); err != nil {
		t.Fatal(err)
	}
	if fastCalls.Load() != callsBefore+1 {
		t.Fatalf("oldest entry was not evicted after exceeding cache capacity")
	}
}

func BenchmarkFlagCacheEvictionParallel(b *testing.B) {
	cfg := posthog.EnabledConfig("phc_bench_evict", "https://us.i.posthog.com")
	cfg.FlagCacheTTLSecs = 60
	cfg.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"featureFlags":{"ok":true}}`)),
			}, nil
		}),
	}
	client := posthog.NewClient(cfg)
	ctx := context.Background()

	// Pre-fill to capacity.
	for i := range 10_000 {
		_, _ = client.GetAllFlags(ctx, fmt.Sprintf("seed-%d", i))
	}

	var seq atomic.Int64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			if n%2 == 0 {
				_, _ = client.GetAllFlags(ctx, fmt.Sprintf("seed-%d", n%1000))
			} else {
				_, _ = client.GetAllFlags(ctx, fmt.Sprintf("new-%d", n))
			}
		}
	})
}

type statefulMarshaler struct {
	calls atomic.Int32
}

func (s *statefulMarshaler) MarshalJSON() ([]byte, error) {
	n := s.calls.Add(1)
	return json.Marshal(fmt.Sprintf("val-%d", n))
}

func TestEvaluateFlagsSingleSerializationAndNoKeyWhenUncached(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var seenValues []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		props, _ := body["person_properties"].(map[string]any)
		val, _ := props["dynamic"].(string)
		mu.Lock()
		seenValues = append(seenValues, val)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"featureFlags":{"ok":true}}`))
	}))
	defer srv.Close()

	// 1. With caching enabled: MarshalJSON called exactly ONCE per EvaluateFlags call.
	cfgCached := posthog.EnabledConfig("phc_single_marshal", srv.URL)
	cfgCached.AllowInsecureHost = true
	cfgCached.FlagCacheTTLSecs = 60
	cfgCached.HTTPClient = srv.Client()
	clientCached := posthog.NewClient(cfgCached)

	sm := &statefulMarshaler{}
	if _, err := clientCached.EvaluateFlags(context.Background(), "u1", nil, map[string]any{"dynamic": sm}); err != nil {
		t.Fatalf("EvaluateFlags cached: %v", err)
	}
	if got := sm.calls.Load(); got != 1 {
		t.Fatalf("expected MarshalJSON to be invoked once with caching enabled, got %d", got)
	}

	// 2. With caching disabled: MarshalJSON also called exactly ONCE.
	cfgUncached := posthog.EnabledConfig("phc_single_marshal", srv.URL)
	cfgUncached.AllowInsecureHost = true
	cfgUncached.FlagCacheTTLSecs = 0
	cfgUncached.HTTPClient = srv.Client()
	clientUncached := posthog.NewClient(cfgUncached)

	sm2 := &statefulMarshaler{}
	if _, err := clientUncached.EvaluateFlags(context.Background(), "u1", nil, map[string]any{"dynamic": sm2}); err != nil {
		t.Fatalf("EvaluateFlags uncached: %v", err)
	}
	if got := sm2.calls.Load(); got != 1 {
		t.Fatalf("expected MarshalJSON to be invoked once with caching disabled, got %d", got)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenValues) != 2 || seenValues[0] != "val-1" || seenValues[1] != "val-1" {
		t.Fatalf("unexpected serialized values sent upstream: %v", seenValues)
	}
}

func TestInjectedHTTPClientInheritsTimeoutWithoutMutatingCaller(t *testing.T) {
	t.Parallel()

	blockingTransport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		<-req.Context().Done()
		return nil, req.Context().Err()
	})

	// 1. Zero-timeout injected client inherits cfg.Timeout() (1s), without mutating caller's client.
	callerClient := &http.Client{Transport: blockingTransport}
	cfg := posthog.EnabledConfig("phc_timeout_test", "https://us.i.posthog.com")
	cfg.TimeoutSecs = 1
	cfg.HTTPClient = callerClient
	client := posthog.NewClient(cfg)

	start := time.Now()
	err := client.Capture(context.Background(), posthog.NewEvent("ev", "u1"))
	elapsed := time.Since(start)
	if !errors.Is(err, posthog.ErrHTTP) {
		t.Fatalf("expected ErrHTTP timeout error, got %v", err)
	}
	if elapsed < 800*time.Millisecond || elapsed > 3*time.Second {
		t.Fatalf("unexpected timeout duration: %v", elapsed)
	}
	if callerClient.Timeout != 0 {
		t.Fatalf("caller HTTPClient.Timeout was mutated to %v", callerClient.Timeout)
	}

	// 2. Explicitly configured positive custom timeout is preserved.
	customClient := &http.Client{
		Transport: blockingTransport,
		Timeout:   150 * time.Millisecond,
	}
	cfgCustom := posthog.EnabledConfig("phc_timeout_custom", "https://us.i.posthog.com")
	cfgCustom.TimeoutSecs = 10
	cfgCustom.HTTPClient = customClient
	clientCustom := posthog.NewClient(cfgCustom)

	start = time.Now()
	err = clientCustom.Capture(context.Background(), posthog.NewEvent("ev", "u1"))
	elapsed = time.Since(start)
	if !errors.Is(err, posthog.ErrHTTP) {
		t.Fatalf("expected ErrHTTP timeout error, got %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("explicit custom HTTPClient.Timeout (150ms) was not preserved: elapsed=%v", elapsed)
	}
}

func TestProxyHandlesUpstreamContentEncodingAndHTTPMethods(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var seenAcceptEncoding string
	var seenMethods []string

	var gzippedJS bytes.Buffer
	gzw := gzip.NewWriter(&gzippedJS)
	_, _ = gzw.Write([]byte("console.log('posthog-ready');"))
	_ = gzw.Close()

	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		mu.Lock()
		seenAcceptEncoding = req.Header.Get("Accept-Encoding")
		seenMethods = append(seenMethods, req.Method)
		mu.Unlock()

		switch req.URL.Path {
		case "/static/gzip.js":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":     []string{"application/javascript"},
					"Content-Encoding": []string{"gzip"},
				},
				Body: io.NopCloser(bytes.NewReader(gzippedJS.Bytes())),
			}, nil
		case "/static/br.js":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":     []string{"application/javascript"},
					"Content-Encoding": []string{"br"},
				},
				Body: io.NopCloser(strings.NewReader("compressed-brotli-bytes")),
			}, nil
		default:
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/javascript"}},
				Body:       io.NopCloser(strings.NewReader("ok")),
			}, nil
		}
	})

	cfg := posthog.EnabledConfig("phc_proxy_test", "https://us.i.posthog.com")
	cfg.ProxyEnabled = true
	cfg.HTTPClient = &http.Client{Transport: transport}
	client := posthog.NewClient(cfg)

	callProxy := func(method, rest string) *web.Response {
		httpReq := httptest.NewRequest(method, "/ingest/"+rest, nil)
		httpReq.SetPathValue("rest", rest)
		return client.ProxyHandler(web.NewRequest(httpReq))
	}

	// 1. Gzip-encoded upstream response is decoded instead of returning raw gzip without Content-Encoding.
	respGzip := callProxy(http.MethodGet, "static/gzip.js")
	if respGzip.Status != http.StatusOK {
		t.Fatalf("gzip proxy status=%d, want 200", respGzip.Status)
	}
	if string(respGzip.Body) != "console.log('posthog-ready');" {
		t.Fatalf("expected decoded JS body, got %q", string(respGzip.Body))
	}
	if ce := respGzip.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("expected empty Content-Encoding after decoding, got %q", ce)
	}
	mu.Lock()
	if seenAcceptEncoding != "identity" {
		t.Fatalf("expected Accept-Encoding: identity upstream, got %q", seenAcceptEncoding)
	}
	mu.Unlock()

	// 2. Unsupported upstream Content-Encoding (br) fails with 502 instead of corrupt plain bytes.
	respBr := callProxy(http.MethodGet, "static/br.js")
	if respBr.Status != http.StatusBadGateway {
		t.Fatalf("unsupported brotli encoding status=%d, want 502", respBr.Status)
	}

	// 3. HEAD retains HEAD method upstream and returns empty body.
	respHead := callProxy(http.MethodHead, "static/gzip.js")
	if respHead.Status != http.StatusOK || len(respHead.Body) != 0 {
		t.Fatalf("HEAD proxy mismatch: status=%d bodyLen=%d", respHead.Status, len(respHead.Body))
	}

	mu.Lock()
	hitsBeforeDisallowed := len(seenMethods)
	if seenMethods[len(seenMethods)-1] != http.MethodHead {
		t.Fatalf("HEAD was converted to %q", seenMethods[len(seenMethods)-1])
	}
	mu.Unlock()

	// 4. Unsupported HTTP methods return 405 without contacting upstream.
	for _, method := range []string{http.MethodPut, http.MethodPatch, http.MethodDelete} {
		resp := callProxy(method, "capture/")
		if resp.Status != http.StatusMethodNotAllowed {
			t.Fatalf("%s status=%d, want 405", method, resp.Status)
		}
		if allow := resp.Header.Get("Allow"); allow == "" {
			t.Fatalf("%s missing Allow header", method)
		}
	}
	mu.Lock()
	if len(seenMethods) != hitsBeforeDisallowed {
		t.Fatalf("unsupported methods contacted upstream: %v", seenMethods)
	}
	mu.Unlock()
}

func TestDistinctIDNormalizationConsistency(t *testing.T) {
	t.Parallel()

	var mu sync.Mutex
	var seenIDs []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		switch r.URL.Path {
		case "/batch/":
			for _, item := range body["batch"].([]any) {
				seenIDs = append(seenIDs, item.(map[string]any)["distinct_id"].(string))
			}
		default:
			seenIDs = append(seenIDs, body["distinct_id"].(string))
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/decide/" {
			_, _ = w.Write([]byte(`{"featureFlags":{"ok":true}}`))
			return
		}
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer srv.Close()

	cfg := posthog.EnabledConfig("phc_norm_id", srv.URL)
	cfg.AllowInsecureHost = true
	cfg.HTTPClient = srv.Client()
	client := posthog.NewClient(cfg)

	ctx := context.Background()
	padded := "  user_42  "

	if err := client.Capture(ctx, posthog.NewEvent("  signup  ", padded)); err != nil {
		t.Fatal(err)
	}
	if err := client.Batch(ctx, []posthog.CaptureEvent{posthog.NewEvent("ev", padded)}); err != nil {
		t.Fatal(err)
	}
	if err := client.Identify(ctx, padded, "  anon_1  ", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := client.Alias(ctx, padded, "  legacy_42  "); err != nil {
		t.Fatal(err)
	}
	if err := client.CaptureException(ctx, padded, "Err", "boom", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := client.EvaluateFlags(ctx, padded, nil, nil); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seenIDs) != 6 {
		t.Fatalf("expected 6 upstream distinct_ids, got %d: %v", len(seenIDs), seenIDs)
	}
	for i, id := range seenIDs {
		if id != "user_42" {
			t.Errorf("call %d sent distinct_id=%q, want %q", i, id, "user_42")
		}
	}
}

func TestCaptureEventGroupPreservesStringMapAndImmutability(t *testing.T) {
	t.Parallel()

	origStrMap := map[string]string{"org": "acme"}
	ev := posthog.NewEvent("purchase", "user_1").
		Prop("$groups", origStrMap).
		Group("team", "alpha")

	groups, ok := ev.Properties["$groups"].(map[string]any)
	if !ok {
		t.Fatalf("expected $groups map[string]any, got %T", ev.Properties["$groups"])
	}
	if groups["org"] != "acme" || groups["team"] != "alpha" {
		t.Fatalf("Group dropped existing map[string]string entries: %+v", groups)
	}
	if _, mutated := origStrMap["team"]; mutated {
		t.Fatalf("original map[string]string was mutated: %+v", origStrMap)
	}

	origAnyMap := map[string]any{"org": "acme"}
	ev2 := posthog.NewEvent("purchase", "user_1").
		Prop("$groups", origAnyMap).
		Group("team", "beta")
	groups2 := ev2.Properties["$groups"].(map[string]any)
	if groups2["org"] != "acme" || groups2["team"] != "beta" {
		t.Fatalf("Group dropped existing map[string]any entries: %+v", groups2)
	}
	if _, mutated := origAnyMap["team"]; mutated {
		t.Fatalf("original map[string]any was mutated: %+v", origAnyMap)
	}
}

func TestCaptureExceptionCanonicalFieldsCannotBeOverwritten(t *testing.T) {
	t.Parallel()

	var captured map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&captured)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	defer srv.Close()

	cfg := posthog.EnabledConfig("phc_exc_canonical", srv.URL)
	cfg.AllowInsecureHost = true
	cfg.HTTPClient = srv.Client()
	client := posthog.NewClient(cfg)

	err := client.CaptureException(context.Background(), "u1", "RealType", "real message", map[string]any{
		"$exception_type":    "FakeType",
		"$exception_message": "fake message",
		"$exception_list":    "not-a-list",
		"order_id":           "ord_99",
	})
	if err != nil {
		t.Fatal(err)
	}

	props := captured["properties"].(map[string]any)
	if props["$exception_type"] != "RealType" {
		t.Fatalf("$exception_type was overwritten: %v", props["$exception_type"])
	}
	if props["$exception_message"] != "real message" {
		t.Fatalf("$exception_message was overwritten: %v", props["$exception_message"])
	}
	list, ok := props["$exception_list"].([]any)
	if !ok || len(list) != 1 {
		t.Fatalf("$exception_list was overwritten: %#v", props["$exception_list"])
	}
	if props["order_id"] != "ord_99" {
		t.Fatalf("custom property order_id missing: %+v", props)
	}
}

func TestErrorIsSemanticsAndNilSafety(t *testing.T) {
	t.Parallel()

	// 1. Ordinary sentinel match.
	if !errors.Is(posthog.ErrAPI, posthog.ErrAPI) {
		t.Fatal("ErrAPI must match ErrAPI")
	}

	// 2. Wrapped source matches sentinel.
	wrappedSrc := fmt.Errorf("outer: %w", posthog.ErrAPI)
	if !errors.Is(wrappedSrc, posthog.ErrAPI) {
		t.Fatal("wrapped source must match ErrAPI")
	}

	// 3. Wrapped target must NOT match unwrapped sentinel.
	wrappedTarget := fmt.Errorf("wrapped target: %w", posthog.ErrAPI)
	if errors.Is(posthog.ErrAPI, wrappedTarget) {
		t.Fatal("sentinel must not match wrapped target")
	}

	// 4. Unrelated error must not match.
	if errors.Is(posthog.ErrAPI, errors.New("other")) {
		t.Fatal("ErrAPI must not match unrelated error")
	}

	// 5. Typed-nil *posthog.Error target must NOT panic and must return false.
	var nilTarget *posthog.Error
	if errors.Is(posthog.ErrAPI, nilTarget) {
		t.Fatal("typed-nil target must not match")
	}
	if nilTarget.Is(posthog.ErrAPI) {
		t.Fatal("typed-nil receiver must not match")
	}
}

func TestDisabledClientNoOpsAllDeliveryMethodsWithInvalidInputs(t *testing.T) {
	t.Parallel()

	var upstreamHits atomic.Int32
	cfg := posthog.DefaultConfig()
	cfg.Enabled = false
	cfg.HTTPClient = &http.Client{
		Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			upstreamHits.Add(1)
			return nil, errors.New("should not be called")
		}),
	}
	client := posthog.NewClient(cfg)
	ctx := context.Background()

	methods := []struct {
		name string
		call func() error
	}{
		{name: "Capture", call: func() error { return client.Capture(ctx, posthog.CaptureEvent{}) }},
		{name: "Batch", call: func() error { return client.Batch(ctx, []posthog.CaptureEvent{{}}) }},
		{name: "Identify", call: func() error { return client.Identify(ctx, "", "", nil, nil) }},
		{name: "IdentifyWithDevice", call: func() error { return client.IdentifyWithDevice(ctx, "", "", "", nil, nil) }},
		{name: "Alias", call: func() error { return client.Alias(ctx, "", "") }},
		{name: "GroupIdentify", call: func() error { return client.GroupIdentify(ctx, "", "", nil) }},
		{name: "CaptureException", call: func() error { return client.CaptureException(ctx, "", "", "", nil) }},
		{name: "EvaluateFlags", call: func() error { _, err := client.EvaluateFlags(ctx, "", nil, nil); return err }},
	}

	for _, tc := range methods {
		if err := tc.call(); err != nil {
			t.Errorf("%s on disabled client returned error: %v", tc.name, err)
		}
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("disabled client made %d upstream calls", upstreamHits.Load())
	}
}

func TestRegisterFailsOnInvalidProxyPathAndTrustedProxyCIDRs(t *testing.T) {
	t.Parallel()

	newAppWithEnv := func(extra map[string]string) (*laravel.App, error) {
		vars := map[string]string{
			"APP_ENV":               "testing",
			"APP_DEBUG":             "true",
			"APP_KEY":               crypt.GenerateKey(crypt.AES256CBC),
			"APP_URL":               "http://localhost",
			"CACHE_STORE":           "memory",
			"SESSION_DRIVER":        "memory",
			"QUEUE_CONNECTION":      "sync",
			"OTEL_SDK_DISABLED":     "true",
			"BROADCAST_CONNECTION":  "discard",
			"FEATURE_STORE":         "memory",
			"MAIL_MAILER":           "log",
			"POSTHOG_ENABLED":       "true",
			"POSTHOG_API_KEY":       "phc_test_reg",
			"POSTHOG_PROXY_ENABLED": "true",
		}
		for k, v := range extra {
			vars[k] = v
		}
		env := config.NewEnv(vars)
		return laravel.New(laravel.Options{
			Env:      env,
			Config:   config.FromEnv(env),
			Packages: []laravel.Package{posthog.New()},
		})
	}

	app1, err1 := newAppWithEnv(map[string]string{"POSTHOG_PROXY_PATH": "ingest"})
	if app1 != nil {
		_ = app1.Close()
	}
	if err1 == nil {
		t.Fatal("expected laravel.New to fail with invalid POSTHOG_PROXY_PATH")
	}
	if !errors.Is(err1, posthog.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid proxy path, got %v", err1)
	}

	app2, err2 := newAppWithEnv(map[string]string{"POSTHOG_TRUSTED_PROXY_CIDRS": "not-a-valid-cidr"})
	if app2 != nil {
		_ = app2.Close()
	}
	if err2 == nil {
		t.Fatal("expected laravel.New to fail with malformed POSTHOG_TRUSTED_PROXY_CIDRS")
	}
	if !errors.Is(err2, posthog.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for invalid trusted proxy CIDRs, got %v", err2)
	}
}
