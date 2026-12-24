package onboarding

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
)

type bearerStub string

func (value bearerStub) Bearer(context.Context) (string, error) { return string(value), nil }

func TestSigningClientSendsOnlyCompleteCSRToActualHTTPSReceiver(t *testing.T) {
	t.Parallel()
	key, csr := testCSR(t)
	privateDER := x509.MarshalPKCS1PrivateKey(key)
	var gotBody []byte
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodPost || request.URL.Path != "/sign" || request.Header.Get("Content-Type") != "application/pkcs10" {
			t.Errorf("sign request = %s %s %q", request.Method, request.URL.Path, request.Header.Get("Content-Type"))
		}
		if request.Header.Get("Authorization") != "Bearer bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" {
			t.Errorf("authorization header did not carry deployment bearer")
		}
		gotBody = append([]byte(nil), requestBody(t, request)...)
		writer.Header().Set("Content-Type", "text/plain")
		_, _ = writer.Write(signedRequest(t, csr))
	}))
	defer receiver.Close()
	client, err := NewSigningClient(receiver.URL+"/sign", receiver.Client(), bearerStub("bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(t.Context(), csr); err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !bytes.Equal(gotBody, csr) {
		t.Fatal("receiver body was not exactly the CSR")
	}
	if bytes.Contains(gotBody, privateDER) {
		t.Fatal("receiver body contained the generated private key")
	}
}

func TestSigningClientRejectsArtifactForDifferentCSR(t *testing.T) {
	t.Parallel()
	_, csr := testCSR(t)
	_, otherCSR := testCSR(t)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("Content-Type", "text/plain")
		_, _ = writer.Write(signedRequest(t, otherCSR))
	}))
	defer receiver.Close()
	client, err := NewSigningClient(receiver.URL+"/sign", receiver.Client(), bearerStub("bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(t.Context(), csr); !errors.Is(err, ErrInvalidSignedRequest) {
		t.Fatalf("Sign error = %v", err)
	}
}

func TestSigningClientRefusesRedirectAndMalformedBearer(t *testing.T) {
	t.Parallel()
	_, csr := testCSR(t)
	redirected := false
	redirect := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/follow" {
			redirected = true
			return
		}
		http.Redirect(writer, request, "/follow", http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	client, err := NewSigningClient(redirect.URL+"/sign", redirect.Client(), bearerStub("bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(t.Context(), csr); !errors.Is(err, ErrInvalidSignedRequest) {
		t.Fatalf("redirect error = %v", err)
	}
	if redirected {
		t.Fatal("signing client followed a redirect")
	}
	if validBearer("bmv1.not-a-uuid.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA") {
		t.Fatal("malformed bearer was accepted")
	}
}

func TestParsePushCertificateRequiresMatchingKeyClientAuthCurrentLifeAndTopic(t *testing.T) {
	t.Parallel()
	key, _ := testCSR(t)
	now := time.Date(2026, 9, 4, 20, 0, 0, 0, time.UTC)
	topic := "com.apple.mgmt.External.example"
	certificate := testCertificate(t, key, topic, now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	facts, err := ParsePushCertificate(certificate, &key.PublicKey, now)
	if err != nil || facts.Topic != topic || !facts.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("facts=%#v err=%v", facts, err)
	}
	other, _ := testCSR(t)
	if _, err := ParsePushCertificate(certificate, &other.PublicKey, now); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("wrong key error = %v", err)
	}
	noClientAuth := testCertificate(t, key, topic, now.Add(-time.Minute), now.Add(time.Hour), nil)
	if _, err := ParsePushCertificate(noClientAuth, &key.PublicKey, now); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("no client auth error = %v", err)
	}
	expired := testCertificate(t, key, topic, now.Add(-2*time.Hour), now.Add(-time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if _, err := ParsePushCertificate(expired, &key.PublicKey, now); !errors.Is(err, ErrInvalidCertificate) {
		t.Fatalf("expired error = %v", err)
	}
}

func TestTopicRenewalComparisonRefusesChange(t *testing.T) {
	t.Parallel()
	if topicMatchesExisting("com.apple.mgmt.External.old", "com.apple.mgmt.External.new") {
		t.Fatal("changed topic was accepted")
	}
	if !topicMatchesExisting("com.apple.mgmt.External.same", "com.apple.mgmt.External.same") {
		t.Fatal("same topic was refused")
	}
}

func topicMatchesExisting(existing, candidate string) bool {
	return existing == "" || existing == candidate
}

func requestBody(t *testing.T, request *http.Request) []byte {
	t.Helper()
	body, err := io.ReadAll(request.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
func testCSR(t *testing.T) (*rsa.PrivateKey, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "push-test"}}, key)
	if err != nil {
		t.Fatal(err)
	}
	return key, csr
}
func signedRequest(t *testing.T, csr []byte) []byte {
	t.Helper()
	artifact, err := plist.Marshal(map[string]any{"PushCertRequestCSR": base64.StdEncoding.EncodeToString(csr), "PushCertSignature": base64.StdEncoding.EncodeToString([]byte{1}), "PushCertCertificateChain": "public chain"})
	if err != nil {
		t.Fatal(err)
	}
	return []byte(base64.StdEncoding.EncodeToString(artifact))
}
func testCertificate(t *testing.T, key crypto.Signer, topic string, notBefore, notAfter time.Time, usages []x509.ExtKeyUsage) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic}}}, NotBefore: notBefore, NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usages}, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{}}, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

type custodyStub struct {
	key          *rsa.PrivateKey
	coordinate   Coordinate
	generated    int
	generatedIDs map[uuid.UUID]struct{}
	stored       bool
}

func (stub *custodyStub) GenerateAndStore(_ context.Context, id uuid.UUID) (Coordinate, error) {
	if stub.generatedIDs == nil {
		stub.generatedIDs = make(map[uuid.UUID]struct{})
	}
	if _, ok := stub.generatedIDs[id]; ok {
		return stub.coordinate, nil
	}
	stub.generatedIDs[id] = struct{}{}
	stub.generated++
	return stub.coordinate, nil
}
func (stub *custodyStub) PublicKey(context.Context, Coordinate) (crypto.PublicKey, error) {
	return &stub.key.PublicKey, nil
}
func (stub *custodyStub) CreateCSR(context.Context, Coordinate) ([]byte, error) {
	_, csr := testCSRWithKey(stub.key)
	return csr, nil
}
func (stub *custodyStub) StoreCertificate(context.Context, uuid.UUID, Coordinate, []byte) (Coordinate, error) {
	stub.stored = true
	return Coordinate{Reference: "secret://push", VersionLocator: "2"}, nil
}

type repositoryStub struct {
	pending       Pending
	existingTopic string
	completed     bool
}

func (stub *repositoryStub) LookupPending(context.Context) (Pending, error) {
	if stub.pending.ID == uuid.Nil {
		return Pending{}, ErrConflict
	}
	return stub.pending, nil
}
func (stub *repositoryStub) Start(_ context.Context, pending Pending) (Pending, error) {
	if stub.pending.ID == uuid.Nil {
		stub.pending = pending
	}
	if stub.pending.ID != pending.ID {
		return Pending{}, ErrConflict
	}
	return stub.pending, nil
}
func (stub *repositoryStub) Complete(ctx context.Context, id uuid.UUID, facts CertificateFacts, _ string, store func(context.Context) (Coordinate, error)) error {
	if stub.pending.ID != id {
		return ErrConflict
	}
	if stub.existingTopic != "" && stub.existingTopic != facts.Topic {
		return ErrTopicChanged
	}
	if _, err := store(ctx); err != nil {
		return err
	}
	stub.completed = true
	return nil
}
func TestServiceRefusesTopicChangingSecondWizardBeforeCertificateStorage(t *testing.T) {
	t.Parallel()
	key, _ := testCSR(t)
	custody := &custodyStub{key: key, coordinate: Coordinate{Reference: "secret://push", VersionLocator: "1"}}
	now := time.Date(2026, 9, 4, 20, 0, 0, 0, time.UTC)
	store := &repositoryStub{existingTopic: "com.apple.mgmt.External.old"}
	signer := testSigningClient(t)
	service, err := NewService(custody, store, signer)
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return now }
	started, err := service.Start(t.Context(), "0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	candidate := testCertificate(t, key, "com.apple.mgmt.External.new", now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	err = service.Import(t.Context(), started.ID, store.pending, candidate, "owner@example.test")
	if !errors.Is(err, ErrTopicChanged) {
		t.Fatalf("Import error=%v", err)
	}
	if custody.stored {
		t.Fatal("changed topic reached certificate storage")
	}
}

func TestServiceSignerFailureAfterPrepareRetainsCommittedSingletonForRecovery(t *testing.T) {
	t.Parallel()
	key, _ := testCSR(t)
	custody := &custodyStub{key: key, coordinate: Coordinate{Reference: "secret://push", VersionLocator: "1"}}
	store := &repositoryStub{}
	signerCalls := 0
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		signerCalls++
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(receiver.Close)
	signer, err := NewSigningClient(receiver.URL+"/sign", receiver.Client(), bearerStub("bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(custody, store, signer)
	if err != nil {
		t.Fatal(err)
	}
	idempotencyKey := "signer-failure-idempotency"
	digest := sha256.Sum256([]byte("brewmdm.mdm-push-onboarding.idempotency/v1\x00" + idempotencyKey))
	if _, err := service.Start(t.Context(), idempotencyKey); !errors.Is(err, ErrSigningUnavailable) {
		t.Fatalf("Start error=%v", err)
	}
	if store.pending.ID != deterministicID(digest) || custody.generated != 1 {
		t.Fatalf("pending=%#v generated=%d", store.pending, custody.generated)
	}
	firstID := store.pending.ID
	if _, err := service.Start(t.Context(), idempotencyKey); !errors.Is(err, ErrSigningUnavailable) {
		t.Fatalf("idempotent retry error=%v", err)
	}
	if store.pending.ID != firstID || custody.generated != 1 {
		t.Fatalf("retry changed identity or custody calls: id=%s generated=%d", store.pending.ID, custody.generated)
	}
	if _, err := service.Recover(t.Context()); !errors.Is(err, ErrSigningUnavailable) {
		t.Fatalf("Recover error=%v", err)
	}
	if store.pending.ID != firstID || custody.generated != 1 || signerCalls != 3 {
		t.Fatalf("recovery changed committed state: id=%s generated=%d signer=%d", store.pending.ID, custody.generated, signerCalls)
	}
}

func testCSRWithKey(key *rsa.PrivateKey) (*rsa.PrivateKey, []byte) {
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "push-test"}}, key)
	if err != nil {
		panic(err)
	}
	return key, csr
}
func testSigningClient(t *testing.T) *SigningClient {
	t.Helper()
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := requestBody(t, r)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(signedRequest(t, body))
	}))
	t.Cleanup(receiver.Close)
	client, err := NewSigningClient(receiver.URL+"/sign", receiver.Client(), bearerStub("bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
	if err != nil {
		t.Fatal(err)
	}
	return client
}
