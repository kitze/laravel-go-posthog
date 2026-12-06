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
