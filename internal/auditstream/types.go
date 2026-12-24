// Package auditstream sends every audit event, in order, to one external log
// destination: an HTTPS endpoint receiving JSON lines or a syslog-over-TLS
// collector. Delivery is cursor-based and at-least-once: the cursor moves only
// after the destination accepted a batch, a failure is retried with capped
// exponential backoff, and an Owner can pause and resume the stream. Payloads
// go through the audit export redaction (auditexport.Redact), so a stream and
// a download disclose the same fields. The destination's shared secret is a
// sealed value; no read returns it.
package auditstream

import (
	"errors"
	"time"
)

// Kind is the transport of a destination.
type Kind string

const (
	// KindHTTPS posts newline-delimited JSON, signed with the shared secret.
	KindHTTPS Kind = "https"
	// KindSyslogTLS writes RFC 5424 messages in RFC 5425 octet-counted frames
	// over TLS.
	KindSyslogTLS Kind = "syslog-tls"
)

// State is whether the stream is delivering.
type State string

const (
	StateActive State = "active"
	StatePaused State = "paused"
)

// FailureCode is the closed reason of the last failed delivery. It is a fixed
// word, never the destination's response or an error string.
type FailureCode string

const (
	FailureUnreachable       FailureCode = "unreachable"
	FailureTimeout           FailureCode = "timeout"
	FailureTLS               FailureCode = "tls"
	FailureRejected          FailureCode = "rejected"
	FailureUnsafeDestination FailureCode = "unsafe-destination"
	FailureSecretUnavailable FailureCode = "secret-unavailable"
	FailureTooLarge          FailureCode = "too-large"
	// FailureRefused is a 400, 415 or 422 answer: the destination understood and
	// refused this payload. With too-large it is the only failure that can lead
	// to skipping an event; a 401, 403 or 404 (credentials, address) never does.
	FailureRefused FailureCode = "refused"
	// FailureServerError is a 5xx or 429 answer: the destination is struggling,
	// which is not a refusal of the content and never skips an event.
	FailureServerError FailureCode = "server-error"
)

var (
	ErrInvalid  = errors.New("audit stream input is invalid")
	ErrNotFound = errors.New("audit stream destination is not configured")
	// ErrStepUpRequired means sealing a secret needs a freshly proved native
	// Owner session; the caller shows an in-place passkey prompt.
	ErrStepUpRequired = errors.New("audit stream change needs a fresh passkey confirmation")
	ErrUnavailable    = errors.New("audit stream is unavailable")
)

// Settings are the delivery knobs. The values in DefaultSettings ship now; the
// console Settings section will own them when the runtime settings store lands.
type Settings struct {
	// BatchEvents is the most events in one delivery.
	BatchEvents int
	// MaximumBatchBytes bounds one delivery's payload.
	MaximumBatchBytes int
	// PollInterval is how often an idle stream looks for new events.
	PollInterval time.Duration
	// RetryBase and RetryMax bound the exponential backoff after a failure.
	RetryBase time.Duration
	RetryMax  time.Duration
	// RequestTimeout bounds one delivery attempt.
	RequestTimeout time.Duration
	// AllowPrivateDestinations lets a destination resolve to a private or
	// shared-space address (an internal collector). Loopback, link-local and
	// cloud metadata addresses are refused whatever it says. The production
	// sender also asks the audit stream's runtime setting on every attempt. Off by default: the destination is
	// Owner-configured but the server must not become a probe of its own network.
	AllowPrivateDestinations bool
}

// DefaultSettings returns the shipped defaults.
func DefaultSettings() Settings {
	return Settings{
		BatchEvents:       100,
		MaximumBatchBytes: 512 << 10,
		PollInterval:      5 * time.Second,
		RetryBase:         5 * time.Second,
		RetryMax:          15 * time.Minute,
		RequestTimeout:    10 * time.Second,
	}
}

func (settings Settings) valid() bool {
	return settings.BatchEvents > 0 && settings.MaximumBatchBytes > 1024 && settings.PollInterval > 0 &&
		settings.RetryBase > 0 && settings.RetryMax >= settings.RetryBase && settings.RequestTimeout > 0
}

// Input configures the destination. Secret is the HTTPS signing secret; empty
// keeps the stored one when the kind is unchanged.
type Input struct {
	Kind     Kind   `json:"kind"`
	Endpoint string `json:"endpoint"`
	Secret   string `json:"secret"`
}

// Gap is a span of audit events the stream could no longer deliver because the
// destination stayed down past the audit retention horizon.
type Gap struct {
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	DetectedAt time.Time `json:"detectedAt"`
	// Reported is true once a gap marker reached the destination.
	Reported bool `json:"reported"`
	// SkippedEvents are events the destination refused again and again and the
	// stream skipped (at most 100).
	SkippedEvents []string `json:"skippedEvents"`
}

// View is the destination as an Owner sees it. It never carries the secret.
type View struct {
	Kind Kind `json:"kind"`
	// Host is the destination host (and port). The path of an HTTPS endpoint
	// can carry a token and is write-only, like the secret: HasPath says one is set.
	Host                string       `json:"host"`
	HasPath             bool         `json:"hasPath"`
	HasSecret           bool         `json:"hasSecret"`
	State               State        `json:"state"`
	LastDeliveredEvent  *string      `json:"lastDeliveredEventId"`
	LastDeliveredAt     *time.Time   `json:"lastDeliveredAt"`
	LastFailureAt       *time.Time   `json:"lastFailureAt"`
	LastFailureCode     *FailureCode `json:"lastFailureCode"`
	ConsecutiveFailures int          `json:"consecutiveFailures"`
	NextAttemptAt       time.Time    `json:"nextAttemptAt"`
	// PendingEvents counts queued events, up to MaximumPending.
	PendingEvents int `json:"pendingEvents"`
	// LagSeconds is the age of the oldest undelivered event, 0 when caught up.
	LagSeconds int64     `json:"lagSeconds"`
	Gap        *Gap      `json:"gap"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

// MaximumPending bounds the pending-event count a view reports.
const MaximumPending = 10_000

// Record is one event ready to send.
type Record struct {
	ID         string
	EventType  string
	OccurredAt time.Time
	// JSON is the redacted event as one JSON object.
	JSON []byte
}
