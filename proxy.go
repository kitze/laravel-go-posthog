package posthog

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/netip"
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

var bogonPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),  // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF Protocol Assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // Benchmarking (RFC 2544)
	netip.MustParsePrefix("240.0.0.0/4"),    // Reserved for future use + broadcast
	netip.MustParsePrefix("100::/64"),       // Discard-only (RFC 6666)
	netip.MustParsePrefix("64:ff9b::/96"),   // NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"), // NAT64 local-use
	netip.MustParsePrefix("2001:db8::/32"),  // Documentation IPv6
}

func parseAddr(raw string) (netip.Addr, bool) {
	candidate := strings.Trim(strings.TrimSpace(raw), `"`)
	if candidate == "" || len(candidate) > 64 {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(candidate); err == nil {
		return addr.Unmap(), true
	}
	if ap, err := netip.ParseAddrPort(candidate); err == nil {
		return ap.Addr().Unmap(), true
	}
	if strings.HasPrefix(candidate, "[") && strings.HasSuffix(candidate, "]") {
		if addr, err := netip.ParseAddr(candidate[1 : len(candidate)-1]); err == nil {
			return addr.Unmap(), true
		}
	}
	if host, _, err := net.SplitHostPort(candidate); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func isTrustedProxyAddr(ip netip.Addr, trusted []netip.Prefix) bool {
	if !ip.IsValid() || len(trusted) == 0 {
		return false
	}
	canonical := ip.Unmap()
	for _, prefix := range trusted {
		if prefix.Contains(canonical) {
			return true
		}
	}
	return false
}

// isPublicClientIP rejects private, loopback, link-local, multicast, unspecified,
// and reserved/bogon IP ranges so spoofed internal addresses in forwarded headers
// are never forwarded upstream.
func isPublicClientIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	canonical := ip.Unmap()
	if canonical.IsUnspecified() ||
		canonical.IsLoopback() ||
		canonical.IsPrivate() ||
		canonical.IsLinkLocalUnicast() ||
		canonical.IsLinkLocalMulticast() ||
		canonical.IsMulticast() ||
		canonical.IsInterfaceLocalMulticast() {
		return false
	}
	for _, prefix := range bogonPrefixes {
		if prefix.Contains(canonical) {
			return false
		}
	}
	return true
}

func singleHeaderPublicIP(headers http.Header, canonicalName string) (netip.Addr, bool) {
	values := headers.Values(canonicalName)
	if len(values) != 1 {
		return netip.Addr{}, false
	}
	raw := strings.TrimSpace(values[0])
	if strings.Contains(raw, ",") {
		return netip.Addr{}, false
	}
	ip, ok := parseAddr(raw)
	if !ok || !isPublicClientIP(ip) {
		return netip.Addr{}, false
	}
	return ip, true
}

// resolveClientIP resolves the client IP for PostHog GeoIP enrichment.
// Forwarding headers (CF-Connecting-IP, True-Client-IP, X-Forwarded-For, X-Real-IP)
// are ignored unless the immediate peer (r.RemoteAddr) matches trusted.
// X-Forwarded-For is walked right-to-left past trusted proxies, and private,
// loopback, or bogon client IPs from forwarded headers are rejected.
func resolveClientIP(r *web.Request, trusted []netip.Prefix) string {
	peer, hasPeer := parseAddr(r.RemoteAddr)
	if !hasPeer || !isTrustedProxyAddr(peer, trusted) {
		if hasPeer && !peer.IsUnspecified() {
			return peer.String()
		}
		return ""
	}

	for _, hdr := range []string{"Cf-Connecting-Ip", "True-Client-Ip"} {
		if ip, ok := singleHeaderPublicIP(r.Header, hdr); ok {
			return ip.String()
		}
	}

	if xffValues := r.Header.Values("X-Forwarded-For"); len(xffValues) > 0 {
		var rawParts []string
		for _, hv := range xffValues {
			for part := range strings.SplitSeq(hv, ",") {
				if trimmed := strings.TrimSpace(part); trimmed != "" {
					rawParts = append(rawParts, trimmed)
				}
			}
		}
		for i := len(rawParts) - 1; i >= 0; i-- {
			ip, ok := parseAddr(rawParts[i])
			if !ok {
				// Stop at malformed hop instead of trusting client-controlled left entries.
				break
			}
			if isTrustedProxyAddr(ip, trusted) {
				continue
			}
			if isPublicClientIP(ip) {
				return ip.String()
			}
			// First untrusted hop is private/loopback/bogon; do not walk further left.
			break
		}
	}

	if ip, ok := singleHeaderPublicIP(r.Header, "X-Real-Ip"); ok {
		return ip.String()
	}

	if isPublicClientIP(peer) {
		return peer.String()
	}
	return ""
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

	method := strings.ToUpper(r.Method)
	switch method {
	case http.MethodPost, http.MethodGet, http.MethodHead:
	default:
		return web.Abort(http.StatusMethodNotAllowed).WithHeader("Allow", "GET, HEAD, POST")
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
	trustedProxies := c.trustedProxies
	c.mu.RUnlock()

	var upstreamReq *http.Request
	switch method {
	case http.MethodPost:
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
	case http.MethodGet, http.MethodHead:
		var err error
		upstreamReq, err = http.NewRequestWithContext(r, method, target, nil)
		if err != nil {
			return web.Abortf(http.StatusBadGateway, "PostHog upstream request failed.")
		}
	}

	// Explicitly never copy Cookie or Authorization headers onto upstreamReq!
	upstreamReq.Header.Set("Accept", "*/*")
	upstreamReq.Header.Set("Accept-Encoding", "identity")
	if ua != "" {
		upstreamReq.Header.Set("User-Agent", ua)
	}
	if lang := sanitizeForwardedHeader(r.Header.Get("Accept-Language")); lang != "" {
		upstreamReq.Header.Set("Accept-Language", lang)
	}
	if ip := resolveClientIP(r, trustedProxies); ip != "" {
		upstreamReq.Header.Set("X-Forwarded-For", ip)
		upstreamReq.Header.Set("X-Real-IP", ip)
	}

	upstreamResp, err := httpClient.Do(upstreamReq)
	if err != nil {
		return web.Abortf(http.StatusBadGateway, "PostHog upstream request failed.")
	}
	defer upstreamResp.Body.Close()

	var respBytes []byte
	if method != http.MethodHead {
		bodyReader := io.Reader(upstreamResp.Body)
		ce := strings.TrimSpace(upstreamResp.Header.Get("Content-Encoding"))
		switch {
		case ce == "" || strings.EqualFold(ce, "identity"):
		case strings.EqualFold(ce, "gzip"):
			gz, err := gzip.NewReader(upstreamResp.Body)
			if err != nil {
				return web.Abortf(http.StatusBadGateway, "Failed to decode PostHog upstream response.")
			}
			defer gz.Close()
			bodyReader = gz
		default:
			return web.Abortf(http.StatusBadGateway, "Unsupported PostHog upstream content encoding.")
		}

		respBytes, err = io.ReadAll(io.LimitReader(bodyReader, MaxProxyBodyBytes+1))
		if err != nil {
			return web.Abortf(http.StatusBadGateway, "PostHog upstream response failed.")
		}
		if len(respBytes) > MaxProxyBodyBytes {
			return web.Abortf(http.StatusBadGateway, "PostHog upstream response too large.")
		}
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
