package posthog

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultHost               = "https://us.i.posthog.com"
	DefaultProxyPath          = "/ingest"
	DefaultTimeoutSecs        = 10
	MinTimeoutSecs            = 1
	MaxTimeoutSecs            = 60
	DefaultFlagCacheTTLSecs   = 60
	MaxFlagCacheTTLSecs       = 86_400
	DefaultMaxAsyncExceptions = 32
	MaxBatchEvents            = 1000
	MaxProxyBodyBytes         = 2 * 1024 * 1024
)

// Config configures the host-agnostic PostHog integration (US Cloud, EU Cloud, or self-hosted).
type Config struct {
	// Enabled is the master kill switch (false by default so unconfigured apps emit zero telemetry).
	Enabled bool

	// APIKey is the PostHog project API key (phc_...). Redacted in String().
	APIKey string

	// PersonalAPIKey is an optional personal API key (phx_...). Never exposed in ClientConfig and redacted in String().
	PersonalAPIKey string

	// Host is the PostHog ingest origin (default "https://us.i.posthog.com").
	Host string

	// AllowInsecureHost permits plain http:// ONLY on loopback hosts (localhost, 127.0.0.0/8, ::1).
	AllowInsecureHost bool

	// TimeoutSecs is the outbound HTTP timeout clamped to 1..=60 seconds (default 10).
	TimeoutSecs int

	// AppName is optionally attached as "app" on captured events.
	AppName string

	// ProxyEnabled enables the opt-in first-party reverse proxy at ProxyPath (default false).
	ProxyEnabled bool

	// ProxyPath is the mounted reverse proxy prefix (default "/ingest").
	ProxyPath string

	// TrustedProxyCIDRs restricts which immediate peer IPs/CIDRs are allowed to supply
	// forwarding headers (CF-Connecting-IP, True-Client-IP, X-Forwarded-For, X-Real-IP)
	// in ProxyHandler. Default empty = fail closed to r.RemoteAddr.
	TrustedProxyCIDRs []string

	// Client feature toggles surfaced via ClientConfig.
	Autocapture       bool
	CapturePageview   bool
	CapturePageleave  bool
	CaptureExceptions bool
	SessionRecording  bool
	PersonProfiles    string
	RespectConsent    bool

	// FlagCacheTTLSecs caches /decide/?v=3 responses (default 60s; 0 disables caching; max 86400s).
	FlagCacheTTLSecs int

	// MaxAsyncExceptions caps concurrent background exception-reporting goroutines per Client (default 32).
	MaxAsyncExceptions int

	// HTTPClient optionally overrides the outbound HTTP client.
	HTTPClient *http.Client

	// Now overrides the clock for deterministic cache testing.
	Now func() time.Time
}

// DefaultConfig returns safe defaults matching laravel-rust-posthog.
func DefaultConfig() Config {
	return Config{
		Enabled:            false,
		Host:               DefaultHost,
		TimeoutSecs:        DefaultTimeoutSecs,
		ProxyPath:          DefaultProxyPath,
		Autocapture:        true,
		CapturePageview:    false,
		CapturePageleave:   true,
		CaptureExceptions:  true,
		SessionRecording:   false,
		PersonProfiles:     "identified_only",
		RespectConsent:     false,
		FlagCacheTTLSecs:   DefaultFlagCacheTTLSecs,
		MaxAsyncExceptions: DefaultMaxAsyncExceptions,
	}
}

// EnabledConfig creates a programmatic enabled Config for tests or standalone usage.
func EnabledConfig(apiKey, host string) Config {
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.APIKey = apiKey
	cfg.Host = host
	return cfg
}

// String redacts APIKey, PersonalAPIKey, and any credentials/query in Host.
func (c Config) String() string {
	apiKey := ""
	if strings.TrimSpace(c.APIKey) != "" {
		apiKey = "[REDACTED]"
	}
	personal := ""
	if strings.TrimSpace(c.PersonalAPIKey) != "" {
		personal = "[REDACTED]"
	}
	return fmt.Sprintf(
		"Config{Enabled:%v, APIKey:%q, PersonalAPIKey:%q, Host:%q, ProxyEnabled:%v, ProxyPath:%q, RespectConsent:%v}",
		c.Enabled, apiKey, personal, sanitizeURLForDebug(c.Host), c.ProxyEnabled, c.ProxyPath, c.RespectConsent,
	)
}

// ValidatedAPIKey checks that APIKey is non-empty and contains only safe ASCII characters.
func (c *Config) ValidatedAPIKey() (string, error) {
	key := strings.TrimSpace(c.APIKey)
	if key == "" {
		return "", wrapError(ErrInvalidConfig, "POSTHOG_API_KEY is not configured", nil)
	}
	if len(key) > 256 {
		return "", wrapError(ErrInvalidConfig, "POSTHOG_API_KEY exceeds 256 bytes", nil)
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return "", wrapError(ErrInvalidConfig, "POSTHOG_API_KEY contains invalid characters", nil)
		}
	}
	return key, nil
}

// ValidatedHost validates Host requiring https:// (or loopback http:// when AllowInsecureHost=true).
func (c *Config) ValidatedHost() (string, error) {
	raw := strings.TrimSpace(c.Host)
	if raw == "" {
		return "", wrapError(ErrInvalidConfig, "POSTHOG_HOST must not be empty", nil)
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] == 0x7f {
			return "", wrapError(ErrInvalidConfig, "POSTHOG_HOST must not contain control characters or whitespace", nil)
		}
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", wrapError(ErrInvalidConfig, "invalid POSTHOG_HOST", err)
	}
	if parsed.User != nil {
		return "", wrapError(ErrInvalidConfig, "POSTHOG_HOST must not embed credentials", nil)
	}
	if parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return "", wrapError(ErrInvalidConfig, "POSTHOG_HOST must not contain query parameters or fragments", nil)
	}
	if parsed.Hostname() == "" {
		return "", wrapError(ErrInvalidConfig, "POSTHOG_HOST must include a host", nil)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "https":
	case "http":
		if !c.AllowInsecureHost || !isLoopbackHost(parsed.Hostname()) {
			return "", wrapError(ErrInvalidConfig, "POSTHOG_HOST must use https:// (plain http:// is only permitted for loopback hosts when POSTHOG_ALLOW_INSECURE_HOST=true)", nil)
		}
	default:
		return "", wrapError(ErrInvalidConfig, fmt.Sprintf("POSTHOG_HOST scheme %q is not allowed; expected https", parsed.Scheme), nil)
	}
	return strings.TrimRight(parsed.String(), "/"), nil
}

// NormalizedProxyPath validates and returns ProxyPath without a trailing slash.
func (c *Config) NormalizedProxyPath() (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(c.ProxyPath), "/")
	if !strings.HasPrefix(trimmed, "/") || len(trimmed) < 2 || strings.Contains(trimmed, "//") || strings.Contains(trimmed, "..") {
		return "", wrapError(ErrInvalidConfig, fmt.Sprintf("invalid POSTHOG_PROXY_PATH %q; must be a clean root-relative prefix like '/ingest'", trimmed), nil)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] == 0x7f {
			return "", wrapError(ErrInvalidConfig, fmt.Sprintf("invalid POSTHOG_PROXY_PATH %q", trimmed), nil)
		}
	}
	return trimmed, nil
}

// ValidatedTrustedProxyPrefixes parses and validates TrustedProxyCIDRs into
// canonical netip.Prefix entries (accepting both CIDR notation and single IPs).
func (c *Config) ValidatedTrustedProxyPrefixes() ([]netip.Prefix, error) {
	if len(c.TrustedProxyCIDRs) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(c.TrustedProxyCIDRs))
	for _, raw := range c.TrustedProxyCIDRs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(entry); err == nil {
			prefixes = append(prefixes, prefix.Masked())
			continue
		}
		if addr, err := netip.ParseAddr(entry); err == nil {
			unmapped := addr.Unmap()
			prefixes = append(prefixes, netip.PrefixFrom(unmapped, unmapped.BitLen()))
			continue
		}
		return nil, wrapError(ErrInvalidConfig, fmt.Sprintf("invalid POSTHOG_TRUSTED_PROXY_CIDRS entry %q: expected IP or CIDR", entry), nil)
	}
	return prefixes, nil
}

func (c *Config) NormalizedPersonProfiles() string {
	if strings.EqualFold(strings.TrimSpace(c.PersonProfiles), "always") {
		return "always"
	}
	return "identified_only"
}

func (c *Config) NormalizedAppName() string {
	return strings.TrimSpace(c.AppName)
}

func (c *Config) Timeout() time.Duration {
	secs := c.TimeoutSecs
	if secs < MinTimeoutSecs {
		secs = MinTimeoutSecs
	}
	if secs > MaxTimeoutSecs {
		secs = MaxTimeoutSecs
	}
	return time.Duration(secs) * time.Second
}

func (c *Config) EffectiveFlagCacheTTL() time.Duration {
	if c.FlagCacheTTLSecs <= 0 {
		return 0
	}
	secs := min(c.FlagCacheTTLSecs, MaxFlagCacheTTLSecs)
	return time.Duration(secs) * time.Second
}

func (c *Config) EffectiveMaxAsyncExceptions() int {
	if c.MaxAsyncExceptions <= 0 {
		return DefaultMaxAsyncExceptions
	}
	return c.MaxAsyncExceptions
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sanitizeURLForDebug(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "[INVALID_URL]"
	}
	if u.User != nil {
		u.User = url.User("[REDACTED]")
	}
	if u.RawQuery != "" {
		u.RawQuery = "[REDACTED]"
	}
	u.Fragment = ""
	return u.String()
}
