package push

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/nanomdm/mdm"
	nanopush "github.com/micromdm/nanomdm/push"
)

func TestClassifyAPNSErrorUsesDocumentedStatusAndReasonPairs(t *testing.T) {
	cases := []struct {
		name  string
		error APNSError
		want  Outcome
	}{
		{name: "bad device token", error: APNSError{Status: http.StatusBadRequest, Reason: "BadDeviceToken"}, want: OutcomeTokenDead},
		{name: "unregistered", error: APNSError{Status: http.StatusGone, Reason: "Unregistered"}, want: OutcomeTokenDead},
		{name: "wrong topic", error: APNSError{Status: http.StatusBadRequest, Reason: "DeviceTokenNotForTopic"}, want: OutcomeRoutingAlarm},
		{name: "disallowed topic", error: APNSError{Status: http.StatusBadRequest, Reason: "TopicDisallowed"}, want: OutcomeRoutingAlarm},
		{name: "bad certificate", error: APNSError{Status: http.StatusForbidden, Reason: "BadCertificate"}, want: OutcomeCertificateAlarm},
		{name: "wrong certificate environment", error: APNSError{Status: http.StatusForbidden, Reason: "BadCertificateEnvironment"}, want: OutcomeCertificateAlarm},
		{name: "rate limited", error: APNSError{Status: http.StatusTooManyRequests, Reason: "TooManyRequests"}, want: OutcomeRetry},
		{name: "service unavailable", error: APNSError{Status: http.StatusServiceUnavailable, Reason: "ServiceUnavailable"}, want: OutcomeRetry},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if got := ClassifyAPNSError(test.error); got != test.want {
				t.Fatalf("ClassifyAPNSError(%v) = %q; want %q", test.error, got, test.want)
			}
		})
	}
}

func TestPushGuardsEnabledAndTopicBeforeCredentialLoad(t *testing.T) {
	loader := &recordingCredentialLoader{}
	client := NewClient("com.apple.mgmt.instance", loader, nil)
	_, err := client.Send(t.Context(), Enrolment{ID: uuid.New(), Enabled: false, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "00"})
	if !errors.Is(err, ErrEnrolmentDisabled) || loader.calls != 0 {
		t.Fatalf("disabled send = %v, credential loads = %d", err, loader.calls)
	}
	_, err = client.Send(t.Context(), Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.other", PushMagic: "magic", TokenHex: "00"})
	if !errors.Is(err, ErrTopicMismatch) || loader.calls != 0 {
		t.Fatalf("mismatched-topic send = %v, credential loads = %d", err, loader.calls)
	}
	_, err = client.Send(t.Context(), Enrolment{ID: uuid.New(), Enabled: true, Topic: "not-an-mdm-topic", PushMagic: "magic", TokenHex: "00"})
	if !errors.Is(err, ErrTopicMismatch) || loader.calls != 0 {
		t.Fatalf("invalid-topic send = %v, credential loads = %d", err, loader.calls)
	}
	_, err = client.Send(t.Context(), Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", TokenHex: "00"})
	if err == nil || loader.calls != 0 {
		t.Fatalf("empty-push-magic send = %v, credential loads = %d", err, loader.calls)
	}
	_, err = client.Send(t.Context(), Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "not-hex"})
	if !errors.Is(err, ErrInvalidPushToken) || loader.calls != 0 {
		t.Fatalf("invalid-token send = %v, credential loads = %d", err, loader.calls)
	}
}

func TestPushRecordsRoutingOutcomeWhenThePreSendTopicGuardRefuses(t *testing.T) {
	loader := &recordingCredentialLoader{}
	recorder := &recordingOutcomeRecorder{}
	client := NewClientWithRecorder("com.apple.mgmt.instance", loader, nil, recorder)
	enrolment := Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.wrong", PushMagic: "magic", TokenHex: "00"}
	outcome, err := client.Send(t.Context(), enrolment)
	if !errors.Is(err, ErrTopicMismatch) || outcome != OutcomeRoutingAlarm {
		t.Fatalf("Send() = (%q, %v), want routing alarm and topic mismatch", outcome, err)
	}
	if len(recorder.outcomes) != 1 || recorder.outcomes[0] != OutcomeRoutingAlarm || recorder.enrolment.ID != enrolment.ID || loader.calls != 0 {
		t.Fatalf("recorded=%v enrolment=%#v credential-loads=%d", recorder.outcomes, recorder.enrolment, loader.calls)
	}
}

func TestPushUsesCanonicalTokenForProviderResponse(t *testing.T) {
	loader := &recordingCredentialLoader{credentials: []Credential{{Certificate: fixtureCertificate(t, 3)}}}
	client := NewClient("com.apple.mgmt.instance", loader, &recordingFactory{})
	outcome, err := client.Send(t.Context(), Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "AB"})
	if err != nil || outcome != OutcomeDelivered {
		t.Fatalf("uppercase-token Send = %q, %v", outcome, err)
	}
}

func TestCoalesceKeepsOnePushPerEnrolment(t *testing.T) {
	first, second := uuid.New(), uuid.New()
	got := Coalesce([]Enrolment{{ID: first}, {ID: first}, {ID: second}, {ID: first}})
	if len(got) != 2 || got[0].ID != first || got[1].ID != second {
		t.Fatalf("coalesced = %#v", got)
	}
}

func TestCredentialIsReloadedForEveryPush(t *testing.T) {
	first := fixtureCertificate(t, 1)
	second := fixtureCertificate(t, 2)
	loader := &recordingCredentialLoader{credentials: []Credential{{Certificate: first}, {Certificate: second}}}
	factory := &recordingFactory{}
	client := NewClient("com.apple.mgmt.instance", loader, factory)
	enrolment := Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "00"}
	for range 2 {
		outcome, err := client.Send(t.Context(), enrolment)
		if err != nil || outcome != OutcomeDelivered {
			t.Fatalf("Send = %q, %v", outcome, err)
		}
	}
	if loader.calls != 2 || factory.calls != 2 || len(factory.serials) != 2 || factory.serials[0] != "1" || factory.serials[1] != "2" {
		t.Fatalf("credential loads = %d, providers = %d, provider serials = %v; want renewal observed per send", loader.calls, factory.calls, factory.serials)
	}
}

// cacheSend sends through a providerCache the way the dispatcher does, so the
// tests below observe loads and provider builds from the real client path.
func cacheSend(t *testing.T, client *Client, cache *providerCache, key providerKey) (Outcome, error) {
	t.Helper()
	outcome, err := client.sendVia(t.Context(), Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "00"}, func(ctx context.Context) (nanopush.PushProvider, error) {
		entry, err := cache.get(key, func() (nanopush.PushProvider, error) { return client.provider(ctx) })
		if err != nil {
			return nil, err
		}
		return entry.provider, nil
	})
	return outcome, err
}

func TestProviderCacheBuildsOneProviderForManyPushes(t *testing.T) {
	loader := &recordingCredentialLoader{credentials: []Credential{{Certificate: fixtureCertificate(t, 1)}, {Certificate: fixtureCertificate(t, 2)}}}
	factory := &recordingFactory{}
	client := NewClient("com.apple.mgmt.instance", loader, factory)
	cache := &providerCache{}
	first := providerKey{reference: "secret/a", version: "1"}
	for range 50 {
		if outcome, err := cacheSend(t, client, cache, first); err != nil || outcome != OutcomeDelivered {
			t.Fatalf("Send = %q, %v", outcome, err)
		}
	}
	if loader.calls != 1 || factory.calls != 1 {
		t.Fatalf("credential loads = %d, providers = %d after 50 pushes under one version; want 1 and 1", loader.calls, factory.calls)
	}
	second := providerKey{reference: "secret/a", version: "2"}
	for range 50 {
		if outcome, err := cacheSend(t, client, cache, second); err != nil || outcome != OutcomeDelivered {
			t.Fatalf("Send = %q, %v", outcome, err)
		}
	}
	if loader.calls != 2 || factory.calls != 2 || factory.serials[1] != "2" {
		t.Fatalf("credential loads = %d, providers = %d, serials = %v after a certificate change; want one rebuild on the new certificate", loader.calls, factory.calls, factory.serials)
	}
	// A renewal that keeps the version but moves the expiry is a new certificate.
	loader.credentials = append(loader.credentials, Credential{Certificate: fixtureCertificate(t, 3)})
	if _, err := cacheSend(t, client, cache, providerKey{reference: "secret/a", version: "2", expiry: time.Now().Add(time.Hour)}); err != nil || factory.calls != 3 {
		t.Fatalf("expiry change: providers = %d, error = %v; want a rebuild", factory.calls, err)
	}
}

func TestProviderCacheRefusesAnExpiredCertificateWithoutUnsealing(t *testing.T) {
	loader := &recordingCredentialLoader{credentials: []Credential{{Certificate: fixtureCertificate(t, 1)}}}
	factory := &recordingFactory{}
	client := NewClient("com.apple.mgmt.instance", loader, factory)
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	cache := &providerCache{now: func() time.Time { return now }}
	key := providerKey{reference: "secret/a", version: "1", expiry: now.Add(time.Hour)}
	if outcome, err := cacheSend(t, client, cache, key); err != nil || outcome != OutcomeDelivered {
		t.Fatalf("Send before expiry = %q, %v", outcome, err)
	}
	// The stored coordinate is unchanged, but the certificate has expired.
	now = key.expiry
	outcome, err := cacheSend(t, client, cache, key)
	var failure *sendFailure
	if err == nil || !errors.As(err, &failure) || failure.stage != "credential" || !credentialFault(outcome, err) {
		t.Fatalf("Send at expiry = %q, %v; want a credential-stage failure that selects the credential retry delay", outcome, err)
	}
	if loader.calls != 1 || factory.calls != 1 {
		t.Fatalf("credential loads = %d, providers = %d; want the refusal to unseal and build nothing", loader.calls, factory.calls)
	}
	if cache.current != nil {
		t.Fatal("expired provider is still cached")
	}
}

func TestProviderCacheEvictsAnExpiredEntryForANewerCertificate(t *testing.T) {
	factory := &closingTestFactory{}
	now := time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC)
	cache := &providerCache{now: func() time.Time { return now }}
	build := func() (nanopush.PushProvider, error) { return factory.NewPushProvider(nil) }
	if _, err := cache.get(providerKey{version: "1", expiry: now.Add(time.Hour)}, build); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Hour)
	if _, err := cache.get(providerKey{version: "2", expiry: now.Add(time.Hour)}, build); err != nil || factory.built != 2 || factory.closed != 1 {
		t.Fatalf("renewed key: built=%d closed=%d err=%v; want the expired provider closed and a new one built", factory.built, factory.closed, err)
	}
}

func TestProviderCacheClosesTheReplacedProvider(t *testing.T) {
	factory := &closingTestFactory{}
	cache := &providerCache{}
	build := func() (nanopush.PushProvider, error) { return factory.NewPushProvider(nil) }
	first, err := cache.get(providerKey{version: "1"}, build)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cache.get(providerKey{version: "1"}, build); err != nil || factory.closed != 0 || factory.built != 1 {
		t.Fatalf("same key: built=%d closed=%d err=%v", factory.built, factory.closed, err)
	}
	second, err := cache.get(providerKey{version: "2"}, build)
	if err != nil || factory.built != 2 || factory.closed != 1 {
		t.Fatalf("new key: built=%d closed=%d err=%v; want the old provider closed", factory.built, factory.closed, err)
	}
	// A worker that failed on the replaced provider must not evict the new one.
	cache.drop(first)
	if got, err := cache.get(providerKey{version: "2"}, build); err != nil || got != second || factory.built != 2 {
		t.Fatalf("stale drop evicted the current provider: built=%d err=%v", factory.built, err)
	}
	cache.drop(second)
	if factory.closed != 2 {
		t.Fatalf("closed = %d after dropping the current provider, want 2", factory.closed)
	}
	if _, err := cache.get(providerKey{version: "2"}, build); err != nil || factory.built != 3 {
		t.Fatalf("after drop: built=%d err=%v; want a rebuild", factory.built, err)
	}
	cache.close()
	if factory.closed != 3 {
		t.Fatalf("closed = %d after cache.close, want 3", factory.closed)
	}
}

func TestProviderCacheBuildFailureIsNotCached(t *testing.T) {
	cache := &providerCache{}
	failures := 0
	build := func() (nanopush.PushProvider, error) {
		failures++
		return nil, errors.New("scripted build failure")
	}
	for range 2 {
		if _, err := cache.get(providerKey{version: "1"}, build); err == nil {
			t.Fatal("build failure was swallowed")
		}
	}
	if failures != 2 {
		t.Fatalf("builds attempted = %d, want 2: a failure must not be cached", failures)
	}
}

func TestProviderCacheConcurrentWorkersShareOneBuild(t *testing.T) {
	cache := &providerCache{}
	var mu sync.Mutex
	builds := 0
	var group sync.WaitGroup
	for range 16 {
		group.Add(1)
		go func() {
			defer group.Done()
			_, err := cache.get(providerKey{version: "1"}, func() (nanopush.PushProvider, error) {
				mu.Lock()
				builds++
				mu.Unlock()
				time.Sleep(10 * time.Millisecond)
				return recordingProvider{}, nil
			})
			if err != nil {
				t.Error(err)
			}
		}()
	}
	group.Wait()
	if builds != 1 {
		t.Fatalf("16 concurrent workers built %d providers, want 1", builds)
	}
}

func TestDefaultFactoryProviderReleasesItsConnections(t *testing.T) {
	provider, err := closingFactory{}.NewPushProvider(fixtureCertificate(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	closer, ok := provider.(interface{ CloseIdleConnections() })
	if !ok {
		t.Fatalf("default provider %T cannot release idle connections", provider)
	}
	closer.CloseIdleConnections()
	if _, err := (closingFactory{}).NewPushProvider(nil); err == nil {
		t.Fatal("a nil certificate built a provider")
	}
}

type closingTestFactory struct{ built, closed int }

func (factory *closingTestFactory) NewPushProvider(*tls.Certificate) (nanopush.PushProvider, error) {
	factory.built++
	return closingTestProvider{factory: factory}, nil
}

type closingTestProvider struct {
	recordingProvider
	factory *closingTestFactory
}

func (provider closingTestProvider) CloseIdleConnections() { provider.factory.closed++ }

func TestBackoffAddsBoundedJitter(t *testing.T) {
	if got, want := Backoff(3, func() float64 { return 0.5 }), 4*BaseBackoff; got != want {
		t.Fatalf("Backoff = %s; want %s", got, want)
	}
}

type recordingCredentialLoader struct {
	calls       int
	credentials []Credential
}

func (loader *recordingCredentialLoader) Load(context.Context) (Credential, error) {
	if loader.calls >= len(loader.credentials) {
		return Credential{}, errors.New("no test credential remaining")
	}
	credential := loader.credentials[loader.calls]
	loader.calls++
	return credential, nil
}

type recordingFactory struct {
	calls   int
	serials []string
}

type recordingOutcomeRecorder struct {
	enrolment Enrolment
	outcomes  []Outcome
}

func (recorder *recordingOutcomeRecorder) Record(_ context.Context, enrolment Enrolment, outcome Outcome) error {
	recorder.enrolment = enrolment
	recorder.outcomes = append(recorder.outcomes, outcome)
	return nil
}

func (factory *recordingFactory) NewPushProvider(certificate *tls.Certificate) (nanopush.PushProvider, error) {
	if certificate == nil || len(certificate.Certificate) != 1 {
		return nil, errors.New("provider received an invalid certificate")
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil {
		return nil, err
	}
	factory.calls++
	factory.serials = append(factory.serials, leaf.SerialNumber.String())
	return recordingProvider{}, nil
}

type recordingProvider struct{}

func (recordingProvider) Push(_ context.Context, infos []*mdm.Push) (map[string]*nanopush.Response, error) {
	return map[string]*nanopush.Response{infos[0].Token.String(): {}}, nil
}

func fixtureCertificate(t *testing.T, serial int64) *tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	now := time.Now().UTC()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "push-test"},
		DNSNames:     []string{"push.test"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "push-test"},
		DNSNames:     []string{"push.test"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
