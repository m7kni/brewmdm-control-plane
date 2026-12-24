// Package push owns certificate APNs delivery guards and provider outcomes.
package push

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	nanohttp "github.com/micromdm/nanomdm/http"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/push"
	"github.com/micromdm/nanomdm/push/nanopush"
)

// BaseBackoff is doubled per retry. A caller persists attempts and schedules
// the resulting duration, rather than holding an HTTP request open.
var BaseBackoff = time.Duration(retryLimits.BaseBackoffSeconds) * time.Second

var (
	ErrEnrolmentDisabled = errors.New("MDM enrolment is disabled")
	ErrTopicMismatch     = errors.New("MDM enrolment topic does not match instance topic")
	ErrInvalidPushMagic  = errors.New("invalid MDM push magic")
	ErrInvalidPushToken  = errors.New("invalid MDM push token")
	// ErrCertificateExpired is the stored push certificate's expiry passing
	// while a cached provider still held it.
	ErrCertificateExpired = errors.New("MDM push certificate has expired")
)

// Credential carries no secret reference or key material. The loader is the
// existing secret-store integration boundary. Client.Send calls it for each
// send; the dispatcher calls it once for each stored certificate version (see
// providerCache) so a certificate renewal takes effect without a process
// restart and without a TLS connection to Apple for every push.
type Credential struct{ Certificate *tls.Certificate }

type CredentialLoader interface {
	Load(context.Context) (Credential, error)
}

// OutcomeRecorder commits the durable state transition for outcomes that
// require operator action. It remains separate from APNs transport so the
// client can be constructed before database composition is available.
type OutcomeRecorder interface {
	Record(context.Context, Enrolment, Outcome) error
}

// Enrolment is the minimum, UUID-keyed delivery projection.
type Enrolment struct {
	ID        uuid.UUID
	Enabled   bool
	Topic     string
	PushMagic string
	TokenHex  string
}

// Outcome is a typed operational result rather than an ad-hoc APNs string.
type Outcome string

const (
	OutcomeDelivered        Outcome = "delivered"
	OutcomeTokenDead        Outcome = "token_dead"
	OutcomeRoutingAlarm     Outcome = "routing_alarm"
	OutcomeCertificateAlarm Outcome = "certificate_alarm"
	OutcomeRetry            Outcome = "retry"
	OutcomeUnknown          Outcome = "unknown"
)

// APNSError is the documented APNs status/reason pair. It is also useful in
// tests because nanopush exposes a wrapped JSON reason but not its status.
type APNSError struct {
	Status int
	Reason string
}

func (err APNSError) Error() string { return fmt.Sprintf("APNs HTTP %d: %s", err.Status, err.Reason) }

type Client struct {
	instanceTopic  string
	loader         CredentialLoader
	factory        push.PushProviderFactory
	recordIncident func(context.Context, Enrolment, Outcome, bool) error
}

func NewClient(instanceTopic string, loader CredentialLoader, factory push.PushProviderFactory) *Client {
	return NewClientWithRecorder(instanceTopic, loader, factory, nil)
}

// NewClientWithRecorder binds delivery to its durable outcome sink. The
// recorder is optional only for isolated transport tests and pre-composition
// construction; a composed server must provide the Postgres recorder.
func NewClientWithRecorder(instanceTopic string, loader CredentialLoader, factory push.PushProviderFactory, recorder OutcomeRecorder) *Client {
	if factory == nil {
		factory = closingFactory{}
	}
	client := &Client{instanceTopic: instanceTopic, loader: loader, factory: factory}
	if recorder != nil {
		client.recordIncident = func(ctx context.Context, enrolment Enrolment, outcome Outcome, _ bool) error {
			return recorder.Record(ctx, enrolment, outcome)
		}
	}
	return client
}

// Send rechecks both device enablement and immutable topic immediately before
// it obtains a provider. The APNs certificate implies the topic, so no
// apns-topic header is ever added by this package.
func (client *Client) Send(ctx context.Context, enrolment Enrolment) (Outcome, error) {
	return client.sendVia(ctx, enrolment, client.provider)
}

// sendVia is Send with the provider source chosen by the caller: the plain
// client builds one per push, the dispatcher takes one from its providerCache.
func (client *Client) sendVia(ctx context.Context, enrolment Enrolment, provide func(context.Context) (push.PushProvider, error)) (Outcome, error) {
	outcome, err := client.send(ctx, enrolment, provide)
	if client != nil && client.recordIncident != nil && outcome.isIncident() {
		if recordErr := client.recordIncident(ctx, enrolment, outcome, isProviderReply(err)); recordErr != nil {
			if err == nil {
				return outcome, recordErr
			}
			return outcome, errors.Join(err, recordErr)
		}
	}
	return outcome, err
}

func (client *Client) send(ctx context.Context, enrolment Enrolment, provide func(context.Context) (push.PushProvider, error)) (Outcome, error) {
	if client == nil {
		return OutcomeUnknown, errors.New("MDM push client is not configured")
	}
	if !enrolment.Enabled {
		return OutcomeUnknown, ErrEnrolmentDisabled
	}
	if enrolment.Topic != client.instanceTopic || !strings.HasPrefix(enrolment.Topic, "com.apple.mgmt.") {
		return OutcomeRoutingAlarm, ErrTopicMismatch
	}
	if enrolment.PushMagic == "" {
		return OutcomeUnknown, ErrInvalidPushMagic
	}
	info := &mdm.Push{Topic: enrolment.Topic, PushMagic: enrolment.PushMagic}
	if err := info.SetTokenString(enrolment.TokenHex); err != nil {
		return OutcomeUnknown, ErrInvalidPushToken
	}
	if client.loader == nil || client.factory == nil {
		return OutcomeUnknown, errors.New("MDM push client is not configured")
	}
	provider, err := provide(ctx)
	if err != nil {
		return OutcomeUnknown, err
	}
	responses, err := provider.Push(ctx, []*mdm.Push{info})
	if err != nil {
		return classifyProviderError(err), &sendFailure{stage: "transport", err: err}
	}
	response := responses[info.Token.String()]
	if response == nil {
		return OutcomeUnknown, &sendFailure{stage: "response", err: errors.New("APNs provider returned no response for MDM token")}
	}
	if response.Err != nil {
		outcome, status := classifyResponseError(response.Err)
		return outcome, &sendFailure{stage: "response", err: response.Err, providerReply: status != 0, status: status}
	}
	return OutcomeDelivered, nil
}

// provider unseals the stored certificate and builds a provider from it. Its
// errors are already staged sendFailures.
func (client *Client) provider(ctx context.Context) (push.PushProvider, error) {
	credential, err := client.loader.Load(ctx)
	if err != nil {
		return nil, &sendFailure{stage: "credential", err: err}
	}
	provider, err := client.factory.NewPushProvider(credential.Certificate)
	if err != nil {
		return nil, &sendFailure{stage: "provider", err: err}
	}
	return provider, nil
}

// providerKey names one stored push certificate. It is the coordinate the
// dispatcher claim already reads, so a renewal changes it without a cache
// invalidation call.
type providerKey struct {
	reference string
	version   string
	expiry    time.Time
}

// cachedProvider is one provider and the key it was built for. Workers hold the
// entry they used so a failure drops that provider and never a newer one.
type cachedProvider struct {
	key      providerKey
	provider push.PushProvider
}

// providerCache holds one provider for the current certificate version, so many
// sends share one HTTP/2 connection to Apple. The first caller after a change
// builds under the lock; concurrent callers wait for it instead of each opening
// a connection.
type providerCache struct {
	mu      sync.Mutex
	current *cachedProvider
	// now is the clock for certificate expiry; nil means time.Now.
	now func() time.Time
}

// get returns the provider for key, building it with build when none is cached
// for key. A different key replaces and closes the previous provider.
//
// A certificate is never served at or after its expiry, even under an
// unchanged coordinate: the entry is evicted and a credential-stage failure
// returned, which is what the uncached path reports when the custody load
// rejects an expired certificate. A zero expiry means none is known.
func (cache *providerCache) get(key providerKey, build func() (push.PushProvider, error)) (*cachedProvider, error) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	now := time.Now()
	if cache.now != nil {
		now = cache.now()
	}
	if cache.current != nil && expired(cache.current.key, now) {
		closeProvider(cache.current)
		cache.current = nil
	}
	if expired(key, now) {
		return nil, &sendFailure{stage: "credential", err: ErrCertificateExpired}
	}
	if cache.current != nil && cache.current.key == key {
		return cache.current, nil
	}
	provider, err := build()
	if err != nil {
		return nil, err
	}
	previous := cache.current
	cache.current = &cachedProvider{key: key, provider: provider}
	closeProvider(previous)
	return cache.current, nil
}

func expired(key providerKey, now time.Time) bool {
	return !key.expiry.IsZero() && !now.Before(key.expiry)
}

// drop forgets entry if it is still the cached provider, so the next send
// rebuilds. Dropping an entry another worker already replaced is a no-op.
func (cache *providerCache) drop(entry *cachedProvider) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if entry == nil || cache.current != entry {
		return
	}
	cache.current = nil
	closeProvider(entry)
}

// close releases the cached provider when the dispatcher stops.
func (cache *providerCache) close() {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	closeProvider(cache.current)
	cache.current = nil
}

// closeProvider releases idle connections of a provider that supports it.
// Requests already in flight finish on their own connection.
func closeProvider(entry *cachedProvider) {
	if entry == nil {
		return
	}
	if closer, ok := entry.provider.(interface{ CloseIdleConnections() }); ok {
		closer.CloseIdleConnections()
	}
}

// closingFactory builds the same provider as nanopush.NewFactory, keeps its
// HTTP client reachable, because nanopush offers no way to release the
// connection of a provider that is being replaced, and puts goAwayTransport
// between nanopush and HTTP/2.
type closingFactory struct{}

type closingProvider struct {
	push.PushProvider
	client *http.Client
}

func (provider closingProvider) CloseIdleConnections() { provider.client.CloseIdleConnections() }

func (closingFactory) NewPushProvider(certificate *tls.Certificate) (push.PushProvider, error) {
	client, err := nanohttp.ClientWithCert(nil, certificate)
	if err != nil {
		return nil, fmt.Errorf("creating mTLS client: %w", err)
	}
	nanopush.UseProxyFromEnvironment(client)
	if err := nanopush.ForceHTTP2(client); err != nil {
		return nil, err
	}
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		return nil, errors.New("push client has no HTTP transport")
	}
	client.Transport = goAwayTransport{Transport: transport}
	inner, err := nanopush.NewFactory(nanopush.WithNewClient(func(*tls.Certificate) (*http.Client, error) { return client, nil })).NewPushProvider(certificate)
	if err != nil {
		return nil, err
	}
	return closingProvider{PushProvider: inner, client: client}, nil
}

// Coalesce preserves FIFO queue state while preventing a burst of enqueues
// from becoming one APNs request per command for the same enrolment.
func Coalesce(enrolments []Enrolment) []Enrolment {
	seen := make(map[uuid.UUID]struct{}, len(enrolments))
	result := make([]Enrolment, 0, len(enrolments))
	for _, enrolment := range enrolments {
		if _, exists := seen[enrolment.ID]; exists {
			continue
		}
		seen[enrolment.ID] = struct{}{}
		result = append(result, enrolment)
	}
	return result
}

// Backoff returns capped exponential retry delay with centered jitter. The
// random input makes the schedule deterministic in tests and independently
// distributed across instances in production.
func Backoff(attempt int, random func() float64) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	if attempt > dispatchAttemptCap {
		attempt = dispatchAttemptCap
	}
	delay := BaseBackoff << (attempt - 1)
	if random == nil {
		return delay
	}
	fraction := random()
	if fraction < 0 {
		fraction = 0
	}
	if fraction > 1 {
		fraction = 1
	}
	return time.Duration(float64(delay) * (1 + (2*fraction-1)*retryLimits.JitterFraction))
}

// ClassifyAPNSError maps Apple's documented combinations. A 410 is dead even
// when an intermediary strips the JSON reason. Dead is not unenrolment: the
// caller invalidates delivery and starts inactivity tracking only.
func ClassifyAPNSError(err APNSError) Outcome {
	if err.Status == 410 || (err.Status == 400 && err.Reason == "BadDeviceToken") || (err.Status == 410 && err.Reason == "Unregistered") {
		return OutcomeTokenDead
	}
	if err.Status == 400 && (err.Reason == "DeviceTokenNotForTopic" || err.Reason == "TopicDisallowed") {
		return OutcomeRoutingAlarm
	}
	if err.Status == 403 && (err.Reason == "BadCertificate" || err.Reason == "BadCertificateEnvironment" || err.Reason == "ExpiredProviderToken") {
		return OutcomeCertificateAlarm
	}
	if err.Status == 429 || (err.Status >= 500 && err.Status < 600) {
		return OutcomeRetry
	}
	return OutcomeUnknown
}

var pushStatus = regexp.MustCompile(`push HTTP status: ([0-9]{3}):`)

func classifyProviderError(err error) Outcome {
	outcome, _ := classifyResponseError(err)
	return outcome
}

// classifyResponseError distinguishes confirmed APNs rejections from failures
// that only drive the retry policy, such as a transport GOAWAY.
func classifyResponseError(err error) (Outcome, int) {
	var jsonError *nanopush.JSONPushError
	switch {
	case isServerGoAway(err):
		return OutcomeRetry, 0
	case !errors.As(err, &jsonError) || jsonError == nil:
		return OutcomeUnknown, 0
	}
	message := err.Error()
	match := pushStatus.FindStringSubmatch(message)
	if len(match) != 2 {
		return OutcomeUnknown, 0
	}
	var status int
	if _, scanErr := fmt.Sscanf(match[1], "%d", &status); scanErr != nil {
		return OutcomeUnknown, 0
	}
	outcome := ClassifyAPNSError(APNSError{Status: status, Reason: jsonError.Reason})
	// nanopush wraps the parsed JSON directly with the HTTP status. A real
	// error status confirms rejection even if the reason has no special policy.
	// Status-like text inside an unrelated error proves nothing.
	if status >= 400 && status < 600 && message == match[0]+" "+jsonError.Error() {
		return outcome, status
	}
	return outcome, 0
}

func (outcome Outcome) isIncident() bool {
	return outcome == OutcomeTokenDead || outcome == OutcomeRoutingAlarm || outcome == OutcomeCertificateAlarm
}
