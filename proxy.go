package posthog

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"strings"

	"go.laravel.com/web"
)

const maxForwardedHeaderBytes = 512

// botUAMarkers matches explicit crawler, scraper, preview-bot, and headless-browser UAs.
// Empty UAs are intentionally not matched so synthetic test requests continue working.
var botUAMarkers = []string{
	"googlebot",
	"googleother",
	"adsbot-google",
	"mediapartners-google",
	"bingbot",
	"msnbot",
	"slurp",
	"duckduckbot",
	"baiduspider",
	"yandexbot",
	"yandex.com/bots",
	"applebot",
	"semrushbot",
	"ahrefsbot",
	"mj12bot",
	"dotbot",
	"petalbot",
	"bytespider",
	"gptbot",
	"oai-searchbot",
	"chatgpt-user",
	"claudebot",
	"claude-web",
	"anthropic-ai",
	"perplexitybot",
	"ccbot",
	"meta-externalagent",
	"facebookexternalhit",
	"twitterbot",
	"slackbot",
	"discordbot",
	"linkedinbot",
	"telegrambot",
	"whatsapp",
	"headlesschrome",
	"phantomjs",
	"puppeteer",
	"playwright",
	"selenium",
	"webdriver",
	"lighthouse",
	"pagespeed",
	"pingdom",
	"uptimerobot",
	"statuscake",
	"datadog",
	"curl/",
	"wget/",
	"python-requests",
	"python-urllib",
	"go-http-client",
	"libwww-perl",
	"scrapy",
	"crawler",
	"spider",
	"bot/",
	"bot;",
}

// IsBotUserAgent reports whether ua contains an explicit crawler/bot/headless marker.
func IsBotUserAgent(ua string) bool {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return false
	}
	lower := strings.ToLower(trimmed)
	for _, marker := range botUAMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isIngestEventPath(subpath string) bool {
	switch strings.TrimRight(strings.TrimLeft(subpath, "/"), "/") {
	case "e", "capture", "batch", "s", "i/v0/e", "engage":
		return true
	default:
		return false
	}
}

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

func sanitizeForwardedHeader(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxForwardedHeaderBytes || hasControlASCII(trimmed) {
		return ""
	}
	return trimmed
}

func parseValidIP(raw string) string {
	candidate := strings.Trim(strings.TrimSpace(raw), `"`)
	if host, _, err := net.SplitHostPort(candidate); err == nil {
		candidate = host
	}
	ip := net.ParseIP(candidate)
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// resolveClientIP picks the best client IP for PostHog GeoIP enrichment:
// CF-Connecting-IP -> True-Client-IP -> first valid X-Forwarded-For -> X-Real-IP -> RemoteAddr.
func resolveClientIP(r *web.Request) string {
	for _, hdr := range []string{"CF-Connecting-IP", "True-Client-IP"} {
		if ip := parseValidIP(r.Header.Get(hdr)); ip != "" {
			return ip
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		for _, part := range strings.Split(xff, ",") {
			if ip := parseValidIP(part); ip != "" {
				return ip
			}
		}
	}
	if ip := parseValidIP(r.Header.Get("X-Real-IP")); ip != "" {
		return ip
	}
	return parseValidIP(r.RemoteAddr)
}

// ProxyHandler is the opt-in first-party reverse proxy for PostHog browser traffic.
//
// Security & fidelity hardening:
//   - Fails closed with 404 unless BOTH Enabled and ProxyEnabled are true.
//   - Strictly allowlists PostHog ingest paths via IsAllowedProxyPath (never an open SSRF proxy).
//   - Strips ALL application Cookie and Authorization headers before forwarding upstream.
//   - Drops explicit bot/crawler User-Agents on ingest endpoints so crawlers never pollute analytics.
//   - Forwards sanitized User-Agent, Accept-Language, Content-Encoding, and client IP
//     (CF-Connecting-IP / X-Forwarded-For / X-Real-IP) so PostHog resolves $browser, $os,
//     $device_type, and GeoIP country/timezone.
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

	ua := sanitizeForwardedHeader(r.Header.Get("User-Agent"))
	if isIngestEventPath(subpath) && IsBotUserAgent(ua) {
		return (&web.Response{
			Status: http.StatusOK,
			Header: make(http.Header),
			Body:   []byte(`{"status":1}`),
		}).
			WithHeader("Content-Type", "application/json").
			WithHeader("Cache-Control", "private, no-store").
			WithHeader("X-Content-Type-Options", "nosniff").
			WithHeader("X-PostHog-Proxy", "bot-filtered")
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
		ct := sanitizeForwardedHeader(r.Header.Get("Content-Type"))
		if ct == "" {
			ct = "application/json"
		}
		upstreamReq.Header.Set("Content-Type", ct)
		if ce := sanitizeForwardedHeader(r.Header.Get("Content-Encoding")); ce != "" {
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
	if ua != "" {
		upstreamReq.Header.Set("User-Agent", ua)
	}
	if lang := sanitizeForwardedHeader(r.Header.Get("Accept-Language")); lang != "" {
		upstreamReq.Header.Set("Accept-Language", lang)
	}
	if ip := resolveClientIP(r); ip != "" {
		upstreamReq.Header.Set("X-Forwarded-For", ip)
		upstreamReq.Header.Set("X-Real-IP", ip)
	}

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
