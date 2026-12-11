package posthog_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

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
