package posthog_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	"github.com/kitze/laravel-go-posthog"
)

type capturedPayload struct {
	APIKey     string         `json:"api_key"`
	Event      string         `json:"event"`
	DistinctID string         `json:"distinct_id"`
	Properties map[string]any `json:"properties"`
}

func newCaptureSink(t *testing.T) (*httptest.Server, func() []capturedPayload) {
	t.Helper()
	var mu sync.Mutex
	var events []capturedPayload

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p capturedPayload
		if err := json.Unmarshal(body, &p); err == nil && p.Event != "" {
			mu.Lock()
			events = append(events, p)
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":1}`))
	}))
	t.Cleanup(srv.Close)

	return srv, func() []capturedPayload {
		mu.Lock()
		defer mu.Unlock()
		out := make([]capturedPayload, len(events))
		copy(out, events)
		return out
	}
}

func TestErrorTrackingMiddlewareAndReportError(t *testing.T) {
	t.Parallel()

	sink, getEvents := newCaptureSink(t)

	etCfg := posthog.ErrorTrackingConfig{
		Sync: true,
		DistinctID: func(r *web.Request) string {
			return r.Header.Get("X-Test-User")
		},
		SkipPaths: []string{"/skip-me"},
	}

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_API_KEY":             "phc_test_err_tracking_123",
		"POSTHOG_HOST":                sink.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_CAPTURE_EXCEPTIONS":  "true",
		"POSTHOG_APP_NAME":            "test-app",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New()},
		Errors: web.Errors{
			Report: posthog.ReportError(etCfg),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/ok", func(*web.Request) *web.Response {
					return web.Text("ok")
				}).Name("ok")
				route.Get("/not-found", func(*web.Request) *web.Response {
					return web.Abort(http.StatusNotFound)
				}).Name("notfound")
				route.Get("/boom-500", func(*web.Request) *web.Response {
					return web.Text("err").WithStatus(http.StatusInternalServerError)
				}).Name("boom500")
				route.Get("/fail-err", func(*web.Request) *web.Response {
					return web.Fail(errors.New("db connection refused"))
				}).Name("failerr")
				route.Get("/panic", func(*web.Request) *web.Response {
					panic("unexpected nil deref")
				}).Name("panic")
				route.Get("/skip-me/500", func(*web.Request) *web.Response {
					return web.Text("skip").WithStatus(http.StatusInternalServerError)
				})
			},
		},
	})

	// 1. 200 and 404 emit zero $exception events.
	for _, p := range []string{"/ok", "/not-found", "/skip-me/500"} {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
	}
	if got := getEvents(); len(got) != 0 {
		t.Fatalf("expected 0 events for 200/404/skipped, got %d: %+v", len(got), got)
	}

	// 2. Direct HTTP 500 response emits one $exception event.
	req500 := httptest.NewRequest(http.MethodGet, "/boom-500", nil)
	req500.Header.Set("X-Test-User", "user_42")
	rec500 := httptest.NewRecorder()
	app.ServeHTTP(rec500, req500)
	if rec500.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec500.Code)
	}
	evs := getEvents()
	if len(evs) != 1 {
		t.Fatalf("expected 1 event after /boom-500, got %d", len(evs))
	}
	if evs[0].Event != "$exception" || evs[0].DistinctID != "user_42" || evs[0].Properties["$exception_type"] != "HTTP 500" {
		t.Fatalf("unexpected 500 event: %+v", evs[0])
	}
	if evs[0].Properties["route"] != "boom500" || evs[0].Properties["source"] != "go-server" {
		t.Fatalf("missing route/source props: %+v", evs[0].Properties)
	}

	// 3. web.Fail(err) emits ONE deduped $exception via ReportError (not doubled by middleware!).
	reqFail := httptest.NewRequest(http.MethodGet, "/fail-err", nil)
	recFail := httptest.NewRecorder()
	app.ServeHTTP(recFail, reqFail)
	if recFail.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from web.Fail, got %d", recFail.Code)
	}
	evs = getEvents()
	if len(evs) != 2 {
		t.Fatalf("expected exactly 2 total events (no duplicate on web.Fail), got %d: %+v", len(evs), evs)
	}
	if !strings.Contains(evs[1].Properties["$exception_message"].(string), "db connection refused") {
		t.Fatalf("expected underlying error message in ReportError event, got %+v", evs[1].Properties)
	}

	// 4. Panic emits one $exception with stack trace and still renders 500 cleanly.
	reqPanic := httptest.NewRequest(http.MethodGet, "/panic", nil)
	recPanic := httptest.NewRecorder()
	app.ServeHTTP(recPanic, reqPanic)
	if recPanic.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 from panic, got %d", recPanic.Code)
	}
	evs = getEvents()
	if len(evs) != 3 {
		t.Fatalf("expected exactly 3 total events (no duplicate on panic), got %d", len(evs))
	}
	if evs[2].Properties["$exception_type"] != "Panic" || !strings.Contains(evs[2].Properties["$exception_message"].(string), "unexpected nil deref") {
		t.Fatalf("unexpected panic event: %+v", evs[2].Properties)
	}
	if stack, _ := evs[2].Properties["stack"].(string); !strings.Contains(stack, "goroutine") {
		t.Fatalf("expected stack trace on panic event, got %q", stack)
	}
}

func TestErrorTrackingRespectsDisabledFlag(t *testing.T) {
	t.Parallel()

	sink, getEvents := newCaptureSink(t)
	etCfg := posthog.ErrorTrackingConfig{Sync: true}

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_API_KEY":             "phc_test_err_disabled_123",
		"POSTHOG_HOST":                sink.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_CAPTURE_EXCEPTIONS":  "false",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New()},
		Errors: web.Errors{
			Report: posthog.ReportError(etCfg),
		},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/boom", func(*web.Request) *web.Response {
					return web.Fail(errors.New("should not report"))
				})
			},
		},
	})

	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if got := getEvents(); len(got) != 0 {
		t.Fatalf("expected 0 events when POSTHOG_CAPTURE_EXCEPTIONS=false, got %d", len(got))
	}
}

type statusError struct {
	code int
	msg  string
}

func (e statusError) Error() string   { return e.msg }
func (e statusError) StatusCode() int { return e.code }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestErrorTrackingBoundedAsyncConcurrencyAndSlotRelease(t *testing.T) {
	t.Parallel()

	const limit = 4
	const totalRequests = 24

	block := make(chan struct{})
	allSlotsFilled := make(chan struct{})
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	var completed atomic.Int32
	var filledOnce sync.Once

	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		if cur >= limit {
			filledOnce.Do(func() { close(allSlotsFilled) })
		}
		defer func() {
			inFlight.Add(-1)
			completed.Add(1)
		}()

		select {
		case <-block:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(`{"status":1}`)),
		}, nil
	})

	var dropCallbacks atomic.Uint64
	etCfg := posthog.ErrorTrackingConfig{
		Sync:         false,
		AsyncTimeout: 2 * time.Second,
		OnDrop: func() {
			dropCallbacks.Add(1)
		},
	}

	var clientRef *posthog.Client
	pkg := posthog.New(func(cfg *posthog.Config) {
		cfg.MaxAsyncExceptions = limit
		cfg.HTTPClient = &http.Client{Transport: transport}
	})
	clientRef = pkg

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":              "true",
		"POSTHOG_API_KEY":              "phc_test_bounded",
		"POSTHOG_HOST":                 "https://us.i.posthog.com",
		"POSTHOG_CAPTURE_EXCEPTIONS":   "true",
		"POSTHOG_MAX_ASYNC_EXCEPTIONS": "4",
	}, laravel.Options{
		Packages: []laravel.Package{pkg},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/boom", func(*web.Request) *web.Response {
					return web.Text("err").WithStatus(http.StatusInternalServerError)
				})
			},
		},
	})

	for i := range totalRequests {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("req %d status=%d, want 500", i, rec.Code)
		}
		if i == limit-1 {
			select {
			case <-allSlotsFilled:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for async exception workers to fill capacity")
			}
		}
	}

	if gotMax := maxInFlight.Load(); gotMax > limit {
		t.Fatalf("max concurrent async exceptions = %d, exceeds limit %d", gotMax, limit)
	}
	dropped := clientRef.DroppedExceptions()
	if dropped == 0 {
		t.Fatalf("expected excess async exceptions to be dropped, got 0")
	}
	if dropCallbacks.Load() != dropped {
		t.Fatalf("OnDrop callbacks (%d) != DroppedExceptions (%d)", dropCallbacks.Load(), dropped)
	}

	// Unblock in-flight workers and verify slots are released for subsequent reports.
	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for completed.Load() < limit && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if completed.Load() < limit {
		t.Fatalf("expected %d completed workers, got %d", limit, completed.Load())
	}

	beforeAfterRelease := completed.Load()
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/boom", nil))
	deadline = time.Now().Add(2 * time.Second)
	for completed.Load() == beforeAfterRelease && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if completed.Load() <= beforeAfterRelease {
		t.Fatal("semaphore slots were not released after in-flight exception workers finished")
	}
}

func TestErrorTrackingNonReportableErrorDoesNotConsumeDedupeFlag(t *testing.T) {
	t.Parallel()

	sink, getEvents := newCaptureSink(t)
	etCfg := posthog.ErrorTrackingConfig{Sync: true}
	report := posthog.ReportError(etCfg)

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_API_KEY":             "phc_test_dedupe_422",
		"POSTHOG_HOST":                sink.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_CAPTURE_EXCEPTIONS":  "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New()},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/val-then-500", func(r *web.Request) *web.Response {
					report(r, statusError{code: http.StatusUnprocessableEntity, msg: "invalid email"})
					return web.Text("internal error").WithStatus(http.StatusInternalServerError)
				}).Name("val_then_500")
			},
		},
	})

	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/val-then-500", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", rec.Code)
	}

	evs := getEvents()
	if len(evs) != 1 {
		t.Fatalf("expected 1 exception event for 500 after 422 report, got %d: %+v", len(evs), evs)
	}
	if evs[0].Properties["$exception_type"] != "HTTP 500" {
		t.Fatalf("expected HTTP 500 event, got %+v", evs[0].Properties)
	}
}

func TestErrorTrackingDerivedHTTPContextPreservesRequestMetadataAndDedupe(t *testing.T) {
	t.Parallel()

	sink, getEvents := newCaptureSink(t)
	etCfg := posthog.ErrorTrackingConfig{
		Sync: true,
		DistinctID: func(r *web.Request) string {
			return r.Header.Get("X-Test-User")
		},
	}
	report := posthog.ReportError(etCfg)

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_API_KEY":             "phc_test_derived_ctx",
		"POSTHOG_HOST":                sink.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_CAPTURE_EXCEPTIONS":  "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New()},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/derived-fail", func(r *web.Request) *web.Response {
					derivedCtx, cancel := context.WithCancel(r.Context())
					defer cancel()
					report(derivedCtx, errors.New("derived context failure"))
					return web.Text("boom").WithStatus(http.StatusInternalServerError)
				}).Name("derived.route")
			},
		},
	})

	req := httptest.NewRequest(http.MethodGet, "/derived-fail", nil)
	req.Header.Set("X-Test-User", "derived_user_99")
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", rec.Code)
	}

	evs := getEvents()
	if len(evs) != 1 {
		t.Fatalf("expected exactly 1 deduped exception event, got %d: %+v", len(evs), evs)
	}
	if evs[0].DistinctID != "derived_user_99" {
		t.Fatalf("distinct_id=%q, want derived_user_99", evs[0].DistinctID)
	}
	if evs[0].Properties["source"] != "go-server" || evs[0].Properties["route"] != "derived.route" {
		t.Fatalf("expected go-server and derived.route metadata, got %+v", evs[0].Properties)
	}
	if !strings.Contains(evs[0].Properties["$exception_message"].(string), "derived context failure") {
		t.Fatalf("unexpected message: %+v", evs[0].Properties)
	}
}

func TestErrorTrackingDeliveryErrorCallback(t *testing.T) {
	t.Parallel()

	// 1. Upstream HTTP 503.
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
	}))
	defer srv503.Close()

	var mu sync.Mutex
	var gotErrors []error
	etCfg := posthog.ErrorTrackingConfig{
		Sync: true,
		OnDeliveryError: func(err error) {
			mu.Lock()
			gotErrors = append(gotErrors, err)
			mu.Unlock()
		},
	}

	app503 := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_API_KEY":             "phc_test_503",
		"POSTHOG_HOST":                srv503.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_CAPTURE_EXCEPTIONS":  "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = srv503.Client()
		})},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/err", func(*web.Request) *web.Response {
					return web.Text("original-body").WithStatus(http.StatusInternalServerError)
				})
			},
		},
	})

	rec503 := httptest.NewRecorder()
	app503.ServeHTTP(rec503, httptest.NewRequest(http.MethodGet, "/err", nil))
	if rec503.Code != http.StatusInternalServerError || rec503.Body.String() != "original-body" {
		t.Fatalf("original response changed: code=%d body=%q", rec503.Code, rec503.Body.String())
	}
	mu.Lock()
	if len(gotErrors) != 1 || !errors.Is(gotErrors[0], posthog.ErrAPI) {
		t.Fatalf("expected 1 ErrAPI delivery error, got %+v", gotErrors)
	}
	gotErrors = nil
	mu.Unlock()

	// 2. Transport error and transport panic.
	transportErr := errors.New("dial tcp: connection refused")
	appTransport := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":            "true",
		"POSTHOG_API_KEY":            "phc_test_transport_err",
		"POSTHOG_HOST":               "https://us.i.posthog.com",
		"POSTHOG_CAPTURE_EXCEPTIONS": "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, transportErr
				}),
			}
		})},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/err", func(*web.Request) *web.Response {
					return web.Text("still-500").WithStatus(http.StatusInternalServerError)
				})
			},
		},
	})

	recT := httptest.NewRecorder()
	appTransport.ServeHTTP(recT, httptest.NewRequest(http.MethodGet, "/err", nil))
	if recT.Code != http.StatusInternalServerError || recT.Body.String() != "still-500" {
		t.Fatalf("original response changed: code=%d body=%q", recT.Code, recT.Body.String())
	}
	mu.Lock()
	if len(gotErrors) != 1 || !errors.Is(gotErrors[0], posthog.ErrHTTP) || !errors.Is(gotErrors[0], transportErr) {
		t.Fatalf("expected 1 ErrHTTP wrapping transportErr, got %+v", gotErrors)
	}
	gotErrors = nil
	mu.Unlock()

	// 3. Panic inside transport is recovered and surfaced to OnDeliveryError.
	appPanic := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":            "true",
		"POSTHOG_API_KEY":            "phc_test_transport_panic",
		"POSTHOG_HOST":               "https://us.i.posthog.com",
		"POSTHOG_CAPTURE_EXCEPTIONS": "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New(func(cfg *posthog.Config) {
			cfg.HTTPClient = &http.Client{
				Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
					panic("broken custom transport")
				}),
			}
		})},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/err", func(*web.Request) *web.Response {
					return web.Text("ok-500").WithStatus(http.StatusInternalServerError)
				})
			},
		},
	})

	recP := httptest.NewRecorder()
	appPanic.ServeHTTP(recP, httptest.NewRequest(http.MethodGet, "/err", nil))
	if recP.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d, want 500", recP.Code)
	}
	mu.Lock()
	if len(gotErrors) != 1 || !strings.Contains(gotErrors[0].Error(), "broken custom transport") {
		t.Fatalf("expected panic error delivered to OnDeliveryError, got %+v", gotErrors)
	}
	mu.Unlock()
}

func TestErrorTrackingRequestURLSchemeClassification(t *testing.T) {
	t.Parallel()

	sink, getEvents := newCaptureSink(t)
	etCfg := posthog.ErrorTrackingConfig{Sync: true}

	app := newTestApp(t, map[string]string{
		"POSTHOG_ENABLED":             "true",
		"POSTHOG_API_KEY":             "phc_test_scheme",
		"POSTHOG_HOST":                sink.URL,
		"POSTHOG_ALLOW_INSECURE_HOST": "true",
		"POSTHOG_CAPTURE_EXCEPTIONS":  "true",
	}, laravel.Options{
		Packages: []laravel.Package{posthog.New()},
		Middleware: func(m *laravel.Middleware, _ *config.Config) {
			m.Web.Append(posthog.NewErrorTrackingMiddleware(etCfg))
		},
		Routes: laravel.Routes{
			Web: func(route *routing.Router, _ *config.Config) {
				route.Get("/boom", func(*web.Request) *web.Response {
					return web.Text("err").WithStatus(http.StatusInternalServerError)
				})
			},
		},
	})

	cases := []struct {
		name    string
		host    string
		withTLS bool
		wantURL string
	}{
		{name: "http localhost", host: "localhost", withTLS: false, wantURL: "http://localhost/boom"},
		{name: "https localhost", host: "localhost", withTLS: true, wantURL: "https://localhost/boom"},
		{name: "http localhost with port", host: "localhost:8080", withTLS: false, wantURL: "http://localhost:8080/boom"},
		{name: "http ipv4 loopback", host: "127.0.0.1:8080", withTLS: false, wantURL: "http://127.0.0.1:8080/boom"},
		{name: "https ipv4 loopback", host: "127.0.0.1:8080", withTLS: true, wantURL: "https://127.0.0.1:8080/boom"},
		{name: "http ipv6 loopback bracketed with port", host: "[::1]:8080", withTLS: false, wantURL: "http://[::1]:8080/boom"},
		{name: "http ipv6 loopback bracketed", host: "[::1]", withTLS: false, wantURL: "http://[::1]/boom"},
		{name: "https ipv6 loopback bracketed", host: "[::1]:8080", withTLS: true, wantURL: "https://[::1]:8080/boom"},
		{name: "non-loopback localhost prefix", host: "localhost.example.com", withTLS: false, wantURL: "https://localhost.example.com/boom"},
	}

	for i, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/boom", nil)
		req.Host = tc.host
		if tc.withTLS {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)

		evs := getEvents()
		if len(evs) != i+1 {
			t.Fatalf("%s: expected %d events, got %d", tc.name, i+1, len(evs))
		}
		if gotURL := evs[i].Properties["$current_url"]; gotURL != tc.wantURL {
			t.Errorf("%s: $current_url = %q, want %q", tc.name, gotURL, tc.wantURL)
		}
	}
}
