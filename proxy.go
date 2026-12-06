package posthog

import (
	"bytes"
	"io"
	"net/http"
	"strings"

	"go.laravel.com/web"
)

// IsAllowedProxyPath strictly allowlists PostHog ingest & static asset paths to prevent open SSRF.
func IsAllowedProxyPath(path string) bool {
	clean := strings.TrimLeft(path, "/")
	if clean == "" || len(clean) > 256 || strings.Contains(clean, "..") || strings.Contains(clean, `\`) {
		return false
	}
	for i := 0; i < len(clean); i++ {
		if clean[i] < 0x20 || clean[i] == 0x7f {
			return false
		}
	}
	lower := strings.ToLower(clean)
	if strings.Contains(lower, "%2e") || strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		return false
	}

	switch strings.TrimRight(clean, "/") {
	case "e", "capture", "batch", "s", "decide", "flags", "i/v0/e", "engage":
		return true
	}
	return strings.HasPrefix(clean, "static/") || strings.HasPrefix(clean, "array/")
}

// ProxyHandler is the opt-in first-party reverse proxy for PostHog browser traffic.
//
// Security hardening:
//   - Fails closed with 404 unless BOTH Enabled and ProxyEnabled are true.
//   - Strictly allowlists PostHog ingest paths via IsAllowedProxyPath (never an open SSRF proxy).
//   - Strips ALL application Cookie and Authorization headers before forwarding upstream.
//   - Caps POST bodies at 2 MiB (413 Content Too Large).
//   - Emits Cache-Control: private, no-store and X-Content-Type-Options: nosniff.
func (c *Client) ProxyHandler(r *web.Request) *web.Response {
	cfg := c.Config()
	if !cfg.Enabled || !cfg.ProxyEnabled {
		return web.Abort(http.StatusNotFound)
	}
	host, err := cfg.ValidatedHost()
	if err != nil {
		return web.Abortf(http.StatusServiceUnavailable, "PostHog host is not configured.")
	}

	subpath := strings.TrimLeft(r.PathValue("rest"), "/")
	// Also inspect raw escaped path to catch %2e / %2f traversal before ServeMux cleaning.
	if rawEscaped := r.URL.EscapedPath(); rawEscaped != "" {
		lowerEsc := strings.ToLower(rawEscaped)
		if strings.Contains(lowerEsc, "%2e") || strings.Contains(lowerEsc, "%5c") {
			return web.Abort(http.StatusNotFound)
		}
	}
	if !IsAllowedProxyPath(subpath) {
		return web.Abort(http.StatusNotFound)
	}
	rawPath := r.URL.Path
	if r.RequestURI != "" {
		rawPath, _, _ = strings.Cut(r.RequestURI, "?")
	}
	if strings.HasSuffix(rawPath, "/") && !strings.HasSuffix(subpath, "/") {
		subpath += "/"
	}

	target := host + "/" + subpath
	if q := r.URL.RawQuery; q != "" && !hasControlASCII(q) {
		target += "?" + q
	}

	c.mu.RLock()
	httpClient := c.httpClient
	c.mu.RUnlock()

	var upstreamReq *http.Request
	if strings.EqualFold(r.Method, http.MethodPost) {
		body, err := io.ReadAll(io.LimitReader(r.Body, MaxProxyBodyBytes+1))
		if err != nil {
			return web.Abortf(http.StatusBadRequest, "Failed to read request body.")
		}
		if len(body) > MaxProxyBodyBytes {
			return web.Abortf(http.StatusRequestEntityTooLarge, "Analytics payload too large.")
		}
		upstreamReq, err = http.NewRequestWithContext(r, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return web.Abortf(http.StatusBadGateway, "PostHog upstream request failed.")
		}
		ct := strings.TrimSpace(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = "application/json"
		}
		upstreamReq.Header.Set("Content-Type", ct)
		if ce := strings.TrimSpace(r.Header.Get("Content-Encoding")); ce != "" && !hasControlASCII(ce) {
			upstreamReq.Header.Set("Content-Encoding", ce)
		}
	} else {
		var err error
		upstreamReq, err = http.NewRequestWithContext(r, http.MethodGet, target, nil)
		if err != nil {
			return web.Abortf(http.StatusBadGateway, "PostHog upstream request failed.")
		}
	}

	// Explicitly never copy Cookie or Authorization headers onto upstreamReq!
	upstreamReq.Header.Set("Accept", "*/*")

	upstreamResp, err := httpClient.Do(upstreamReq)
	if err != nil {
		return web.Abortf(http.StatusBadGateway, "PostHog upstream request failed.")
	}
	defer upstreamResp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(upstreamResp.Body, MaxProxyBodyBytes+1))
	if err != nil {
		return web.Abortf(http.StatusBadGateway, "PostHog upstream response failed.")
	}
	if len(respBytes) > MaxProxyBodyBytes {
		return web.Abortf(http.StatusBadGateway, "PostHog upstream response too large.")
	}

	ct := strings.TrimSpace(upstreamResp.Header.Get("Content-Type"))
	if ct == "" {
		ct = "application/json"
	}

	return (&web.Response{
		Status: upstreamResp.StatusCode,
		Header: make(http.Header),
		Body:   respBytes,
	}).
		WithHeader("Content-Type", ct).
		WithHeader("Cache-Control", "private, no-store").
		WithHeader("X-Content-Type-Options", "nosniff")
}

func hasControlASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}
