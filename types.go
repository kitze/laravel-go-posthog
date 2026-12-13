package posthog

import (
	"fmt"
	"maps"
	"net/http"
	"strings"
)

// Sentinel errors returned by PostHog operations, implementing StatusCode() int for Laravel.
var (
	ErrInvalidConfig  = &Error{Status: http.StatusInternalServerError, Code: "invalid_config", Message: "invalid PostHog configuration"}
	ErrInvalidRequest = &Error{Status: http.StatusUnprocessableEntity, Code: "invalid_request", Message: "invalid PostHog request"}
	ErrAPI            = &Error{Status: http.StatusBadGateway, Code: "posthog_api_error", Message: "PostHog API request failed"}
	ErrHTTP           = &Error{Status: http.StatusBadGateway, Code: "posthog_http_error", Message: "PostHog HTTP request failed"}
)

// Error is a structured PostHog error with an HTTP status code.
type Error struct {
	Status         int
	Code           string
	Message        string
	UpstreamStatus int
	Err            error
}

func (e *Error) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return http.StatusText(e.Status)
}

func (e *Error) StatusCode() int {
	if e.Status > 0 {
		return e.Status
	}
	return http.StatusInternalServerError
}

func (e *Error) Unwrap() error { return e.Err }

func (e *Error) Is(target error) bool {
	other, ok := target.(*Error)
	return ok && e != nil && other != nil && e.Code != "" && e.Code == other.Code
}

func wrapError(base *Error, detail string, cause error) *Error {
	msg := base.Message
	if detail != "" {
		msg = fmt.Sprintf("%s: %s", base.Message, detail)
	}
	return &Error{
		Status:  base.Status,
		Code:    base.Code,
		Message: msg,
		Err:     cause,
	}
}

// CaptureEvent represents an analytics event sent to PostHog /capture/ or /batch/.
type CaptureEvent struct {
	Event      string         `json:"event"`
	DistinctID string         `json:"distinct_id"`
	Properties map[string]any `json:"properties,omitempty"`
	Timestamp  string         `json:"timestamp,omitempty"`
}

// NewEvent constructs a CaptureEvent with an initialized Properties map.
func NewEvent(event, distinctID string) CaptureEvent {
	return CaptureEvent{
		Event:      event,
		DistinctID: distinctID,
		Properties: make(map[string]any),
	}
}

// Prop sets a single property on the event and returns a new CaptureEvent without mutating the receiver's map.
func (e CaptureEvent) Prop(key string, value any) CaptureEvent {
	props := make(map[string]any, len(e.Properties)+1)
	maps.Copy(props, e.Properties)
	props[key] = value
	e.Properties = props
	return e
}

// DeviceID attaches $device_id so server-side funnel events stitch onto anonymous browser sessions.
func (e CaptureEvent) DeviceID(deviceID string) CaptureEvent {
	if id := strings.TrimSpace(deviceID); id != "" {
		return e.Prop("$device_id", id)
	}
	return e
}

// SetPersonProps attaches $set person properties.
func (e CaptureEvent) SetPersonProps(props map[string]any) CaptureEvent {
	if len(props) > 0 {
		cp := make(map[string]any, len(props))
		maps.Copy(cp, props)
		return e.Prop("$set", cp)
	}
	return e
}

// SetOncePersonProps attaches $set_once person properties.
func (e CaptureEvent) SetOncePersonProps(props map[string]any) CaptureEvent {
	if len(props) > 0 {
		cp := make(map[string]any, len(props))
		maps.Copy(cp, props)
		return e.Prop("$set_once", cp)
	}
	return e
}

// Group attaches a $groups entry associating this event with a PostHog group without mutating the receiver's maps.
func (e CaptureEvent) Group(groupType, groupKey string) CaptureEvent {
	props := make(map[string]any, len(e.Properties)+1)
	maps.Copy(props, e.Properties)
	var groups map[string]any
	switch existing := props["$groups"].(type) {
	case map[string]any:
		groups = make(map[string]any, len(existing)+1)
		maps.Copy(groups, existing)
	case map[string]string:
		groups = make(map[string]any, len(existing)+1)
		for k, v := range existing {
			groups[k] = v
		}
	default:
		groups = make(map[string]any, 1)
	}
	groups[groupType] = groupKey
	props["$groups"] = groups
	e.Properties = props
	return e
}

// WithTimestamp sets an explicit ISO-8601 UTC timestamp for historical backfills.
func (e CaptureEvent) WithTimestamp(isoTimestamp string) CaptureEvent {
	e.Timestamp = isoTimestamp
	return e
}

// FeatureFlagsResponse holds evaluated feature flags and payloads returned by POST /decide/?v=3.
type FeatureFlagsResponse struct {
	FeatureFlags              map[string]any `json:"featureFlags"`
	FeatureFlagPayloads       map[string]any `json:"featureFlagPayloads"`
	ErrorsWhileComputingFlags bool           `json:"errorsWhileComputingFlags"`
}

// IsEnabled returns true when key evaluates to bool true or a non-empty multivariate string variant.
func (r *FeatureFlagsResponse) IsEnabled(key string) bool {
	if r == nil || r.FeatureFlags == nil {
		return false
	}
	val, ok := r.FeatureFlags[key]
	if !ok {
		return false
	}
	switch v := val.(type) {
	case bool:
		return v
	case string:
		return v != ""
	default:
		return false
	}
}

// Variant returns the multivariate string variant for key if present.
func (r *FeatureFlagsResponse) Variant(key string) (string, bool) {
	if r == nil || r.FeatureFlags == nil {
		return "", false
	}
	s, ok := r.FeatureFlags[key].(string)
	return s, ok && s != ""
}

// Payload returns the JSON payload attached to key if present.
func (r *FeatureFlagsResponse) Payload(key string) (any, bool) {
	if r == nil || r.FeatureFlagPayloads == nil {
		return nil, false
	}
	v, ok := r.FeatureFlagPayloads[key]
	return v, ok
}

// ClientConfig is the sanitized public configuration for frontend / Inertia hydration.
// Never exposes PersonalAPIKey; automatically routes APIHost through ProxyPath when ProxyEnabled=true.
type ClientConfig struct {
	Enabled           bool   `json:"enabled"`
	APIKey            string `json:"apiKey,omitempty"`
	APIHost           string `json:"apiHost,omitempty"`
	Autocapture       bool   `json:"autocapture"`
	CapturePageview   bool   `json:"capturePageview"`
	CapturePageleave  bool   `json:"capturePageleave"`
	CaptureExceptions bool   `json:"captureExceptions"`
	SessionRecording  bool   `json:"sessionRecording"`
	PersonProfiles    string `json:"personProfiles"`
	RespectConsent    bool   `json:"respectConsent"`
	AppName           string `json:"appName,omitempty"`
}

// DisabledClientConfig returns a safe disabled ClientConfig.
func DisabledClientConfig(respectConsent bool) ClientConfig {
	return ClientConfig{
		Enabled:        false,
		PersonProfiles: "identified_only",
		RespectConsent: respectConsent,
	}
}
