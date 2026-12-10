package posthog_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
			m.Proxies = []string{"10.0.0.2/32", "172.16.0.9/32"}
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
