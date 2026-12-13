package posthog

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"go.laravel.com/web"
)

const (
	defaultMaxStackBytes = 4096
	defaultAsyncTimeout  = 5 * time.Second
)

type errorReportedKey struct{}

type requestReportState struct {
	request  *web.Request
	reported atomic.Bool
}

// ErrorTrackingConfig tunes automatic server-side $exception reporting for
// ErrorTrackingMiddleware and ReportError. Zero value uses safe production defaults.
type ErrorTrackingConfig struct {
	// DistinctID resolves the PostHog distinct_id for an HTTP request.
	// When nil or returning empty, falls back to the PostHog cookie $device_id, then "server".
	DistinctID func(r *web.Request) string

	// SkipPaths lists URL path prefixes ignored by automatic error capture
	// (the PostHog reverse proxy prefix is always skipped).
	SkipPaths []string

	// DisablePanics disables panic capture in ErrorTrackingMiddleware when true.
	DisablePanics bool

	// Disable5xx disables automatic HTTP 5xx response capture in ErrorTrackingMiddleware when true.
	Disable5xx bool

	// MaxStackBytes caps captured panic stack traces (default 4096).
	MaxStackBytes int

	// AsyncTimeout bounds the detached PostHog capture request (default 5s).
	AsyncTimeout time.Duration

	// Sync executes CaptureException synchronously instead of in a background goroutine.
	// Intended for tests; keep false in production so telemetry never adds request latency.
	Sync bool

	// OnDeliveryError is optionally called when automatic exception delivery returns an error
	// or recovers from a panic. Invoked outside the reporting pipeline with panic recovery.
	OnDeliveryError func(error)

	// OnDrop is optionally called when an asynchronous exception is dropped because the
	// client's background exception concurrency limit is saturated.
	OnDrop func()
}

// ErrorTrackingMiddleware captures unhandled panics (re-panicking after scheduling telemetry)
// and HTTP 5xx responses as server-side PostHog $exception events.
//
// Pair with web.Errors{ Report: posthog.ReportError(...) } to also capture detailed Go error
// types from web.Fail(err) without duplicate events on the same request.
type ErrorTrackingMiddleware struct {
	Config ErrorTrackingConfig
}

// NewErrorTrackingMiddleware constructs an ErrorTrackingMiddleware with optional configuration.
func NewErrorTrackingMiddleware(cfg ...ErrorTrackingConfig) ErrorTrackingMiddleware {
	var c ErrorTrackingConfig
	if len(cfg) > 0 {
		c = cfg[0]
	}
	return ErrorTrackingMiddleware{Config: c}
}

// Handle implements web.Middleware.
func (m ErrorTrackingMiddleware) Handle(r *web.Request, next web.Next) (resp *web.Response) {
	ph := From(r)
	if ph == nil || !ph.IsActive() || !ph.Config().CaptureExceptions {
		return next(r)
	}
	if shouldSkipPath(r.URL.Path, ph.Config().ProxyPath, m.Config.SkipPaths) {
		return next(r)
	}

	// Attach per-request reporting state so web.Errors.Report (including via derived contexts)
	// and ErrorTrackingMiddleware share request metadata and never emit duplicate $exception events.
	state := &requestReportState{}
	r = r.WithContext(context.WithValue(r.Context(), errorReportedKey{}, state))
	state.request = r

	if !m.Config.DisablePanics {
		defer func() {
			if rec := recover(); rec != nil {
				if state.reported.CompareAndSwap(false, true) {
					maxStack := m.Config.MaxStackBytes
					if maxStack <= 0 {
						maxStack = defaultMaxStackBytes
					}
					stack := string(debug.Stack())
					if len(stack) > maxStack {
						stack = stack[:maxStack]
					}
					extra := requestErrorProps(r, http.StatusInternalServerError)
					extra["stack"] = stack
					dispatchException(r, ph, m.Config, resolveDistinctID(r, ph, m.Config), "Panic", fmt.Sprintf("panic on %s %s: %v", r.Method, r.URL.Path, rec), extra)
				}
				panic(rec)
			}
		}()
	}

	resp = next(r)

	if !m.Config.Disable5xx && resp != nil && resp.Status >= http.StatusInternalServerError {
		if state.reported.CompareAndSwap(false, true) {
			extra := requestErrorProps(r, resp.Status)
			dispatchException(
				r,
				ph,
				m.Config,
				resolveDistinctID(r, ph, m.Config),
				fmt.Sprintf("HTTP %d", resp.Status),
				fmt.Sprintf("%s %s returned HTTP %d", r.Method, r.URL.Path, resp.Status),
				extra,
			)
		}
	}

	return resp
}

// ReportError returns a web.Errors.Report callback that forwards server errors
// (web.Fail(err), unhandled middleware/handler errors, or background errors)
// to PostHog as $exception events.
func ReportError(cfg ...ErrorTrackingConfig) func(ctx context.Context, err error) {
	var c ErrorTrackingConfig
	if len(cfg) > 0 {
		c = cfg[0]
	}
	return func(ctx context.Context, err error) {
		if err == nil || ctx == nil {
			return
		}
		ph := From(ctx)
		if ph == nil || !ph.IsActive() || !ph.Config().CaptureExceptions {
			return
		}

		var r *web.Request
		var state *requestReportState
		if direct, ok := ctx.(*web.Request); ok && direct != nil {
			r = direct
			if s, ok := direct.Context().Value(errorReportedKey{}).(*requestReportState); ok && s != nil {
				state = s
			}
		} else if s, ok := ctx.Value(errorReportedKey{}).(*requestReportState); ok && s != nil {
			state = s
			r = s.request
		}

		if r != nil {
			if shouldSkipPath(r.URL.Path, ph.Config().ProxyPath, c.SkipPaths) {
				return
			}
			status := web.StatusOf(err)
			if status < http.StatusInternalServerError {
				return
			}
			if state != nil && !state.reported.CompareAndSwap(false, true) {
				return
			}
			extra := requestErrorProps(r, status)
			exType := exceptionTypeAndStack(err, c.MaxStackBytes, extra)
			dispatchException(r, ph, c, resolveDistinctID(r, ph, c), exType, err.Error(), extra)
			return
		}

		// Background / non-HTTP context (queue job, scheduled task, command).
		extra := map[string]any{
			"source": "go-background",
		}
		exType := exceptionTypeAndStack(err, c.MaxStackBytes, extra)
		dispatchException(ctx, ph, c, "server", exType, err.Error(), extra)
	}
}

func exceptionTypeAndStack(err error, maxStackBytes int, extra map[string]any) string {
	var panicErr *web.PanicError
	if errors.As(err, &panicErr) && panicErr != nil {
		if len(panicErr.Stack) > 0 {
			maxStack := maxStackBytes
			if maxStack <= 0 {
				maxStack = defaultMaxStackBytes
			}
			stack := string(panicErr.Stack)
			if len(stack) > maxStack {
				stack = stack[:maxStack]
			}
			extra["stack"] = stack
		}
		return "Panic"
	}
	return fmt.Sprintf("%T", err)
}

func shouldSkipPath(path, proxyPath string, skipPaths []string) bool {
	trimmedProxy := strings.TrimRight(strings.TrimSpace(proxyPath), "/")
	if trimmedProxy != "" && (path == trimmedProxy || strings.HasPrefix(path, trimmedProxy+"/")) {
		return true
	}
	for _, prefix := range skipPaths {
		p := strings.TrimSpace(prefix)
		if p != "" && strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func resolveDistinctID(r *web.Request, ph *Client, cfg ErrorTrackingConfig) (id string) {
	if cfg.DistinctID != nil {
		func() {
			defer func() { _ = recover() }()
			id = strings.TrimSpace(cfg.DistinctID(r))
		}()
		if id != "" {
			return id
		}
	}
	if ph != nil {
		if devID, ok := ph.ExtractDeviceID(r); ok && devID != "" {
			return devID
		}
	}
	return "server"
}

func requestErrorProps(r *web.Request, status int) map[string]any {
	props := map[string]any{
		"source": "go-server",
		"method": r.Method,
		"path":   r.URL.Path,
		"status": status,
	}
	if r.Host != "" {
		props["host"] = r.Host
		scheme := "https"
		if r.TLS == nil && isLoopbackHost(extractHostName(r.Host)) {
			scheme = "http"
		}
		props["$current_url"] = scheme + "://" + r.Host + r.URL.Path
	}
	if route := r.Route(); route.Name != "" {
		props["route"] = route.Name
	}
	return props
}

func extractHostName(host string) string {
	if net.ParseIP(host) != nil {
		return host
	}
	return (&url.URL{Host: host}).Hostname()
}

func dispatchException(ctx context.Context, ph *Client, cfg ErrorTrackingConfig, distinctID, exType, msg string, extra map[string]any) {
	timeout := cfg.AsyncTimeout
	if timeout <= 0 {
		timeout = defaultAsyncTimeout
	}
	notifyErr := func(err error) {
		if err == nil || cfg.OnDeliveryError == nil {
			return
		}
		defer func() { _ = recover() }()
		cfg.OnDeliveryError(err)
	}
	send := func() {
		defer func() {
			if rec := recover(); rec != nil {
				var panicErr error
				if err, ok := rec.(error); ok {
					panicErr = fmt.Errorf("posthog exception delivery panicked: %w", err)
				} else {
					panicErr = fmt.Errorf("posthog exception delivery panicked: %v", rec)
				}
				notifyErr(panicErr)
			}
		}()
		detached, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		if err := ph.CaptureException(detached, distinctID, exType, msg, extra); err != nil {
			notifyErr(err)
		}
	}
	if cfg.Sync {
		send()
		return
	}
	slots := ph.getExceptionSlots()
	select {
	case slots <- struct{}{}:
		go func() {
			defer func() { <-slots }()
			send()
		}()
	default:
		ph.droppedExceptions.Add(1)
		if cfg.OnDrop != nil {
			func() {
				defer func() { _ = recover() }()
				cfg.OnDrop()
			}()
		}
	}
}
