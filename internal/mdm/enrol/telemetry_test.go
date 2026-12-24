package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"go.opentelemetry.io/otel/attribute"
)

type telemetryChallenge struct {
	accepted bool
	err      error
}

func (c telemetryChallenge) Consume(context.Context, string) (bool, error) { return c.accepted, c.err }

type telemetryAtomicChallenge struct {
	telemetryChallenge
	commitAccepted bool
	commitErr      error
}

func (c telemetryAtomicChallenge) CheckChallenge(context.Context, string) (bool, error) {
	return c.accepted, c.err
}
func (c telemetryAtomicChallenge) ConsumeAndRecord(context.Context, string, *x509.Certificate) (bool, error) {
	return c.commitAccepted, c.commitErr
}

type telemetryIdentityStore struct{}

func (telemetryIdentityStore) RecordCertificate(context.Context, *x509.Certificate) error {
	return errors.New("private-persistence-error")
}
func (telemetryIdentityStore) RecordRenewedCertificate(context.Context, *x509.Certificate, *x509.Certificate) error {
	return errors.New("private-persistence-error")
}

// telemetryBridgeError is a persistence failure the ADE bridge refused with one
// closed cause, with private text that must never be exported.
type telemetryBridgeError struct{ cause obs.Cause }

func (telemetryBridgeError) Error() string            { return "private-bridge-error" }
func (e telemetryBridgeError) ClosedCause() obs.Cause { return e.cause }

type telemetryBridgeStore struct{ err error }

func (telemetryBridgeStore) RecordCertificate(context.Context, *x509.Certificate) error { return nil }
func (s telemetryBridgeStore) RecordRenewedCertificate(context.Context, *x509.Certificate, *x509.Certificate) error {
	return s.err
}

type telemetryReadError struct{}

func (telemetryReadError) Read([]byte) (int, error) { return 0, errors.New("private-read-error") }
func (telemetryReadError) Close() error             { return nil }

func TestSCEPRefusalTelemetry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, key := certificateAuthority(t, now, now.Add(365*24*time.Hour))
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	client := selfSignedCertificate(t, now, clientKey, "private-device-serial")
	csr := certificateRequest(t, clientKey, "private-device-serial", "private-enrolment-challenge")
	raw := scepRequest(t, scep.PKCSReq, ca, client, clientKey, csr)
	issued, err := (SCEPAuthority{Certificate: ca, Key: key, Now: func() time.Time { return now }, RenewalWindow: time.Hour}).issue(csr)
	if err != nil {
		t.Fatal(err)
	}
	renewal := scepRequest(t, scep.RenewalReq, ca, issued, clientKey, csr)
	update := scepRequest(t, scep.UpdateReq, ca, issued, clientKey, csr)
	// #nosec G403 -- deliberately weak key exercises the actual public refusal.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weak := scepRequest(t, scep.PKCSReq, ca, client, clientKey, certificateRequest(t, weakKey, "private-weak-device", "private-enrolment-challenge"))
	otherCA, _ := certificateAuthority(t, now, now.Add(365*24*time.Hour))
	wrongEnvelope := scepRequest(t, scep.PKCSReq, otherCA, client, clientKey, csr)
	// A valid signed CertRep is parseable but not an enrolment request.
	signed, err := pkcs7.NewSignedData([]byte("private-response-body"))
	if err != nil {
		t.Fatal(err)
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	err = signed.AddSigner(client, clientKey, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}, Value: "private-transaction"},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}, Value: scep.CertRep},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 3}, Value: scep.SUCCESS},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 6}, Value: []byte("private-recipient-nonce")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	unsupported, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	base := SCEPAuthority{Certificate: ca, Root: ca, Key: key, RenewalWindow: 30 * 24 * time.Hour, Now: func() time.Time { return now }, Challenges: telemetryChallenge{accepted: true}, Revocations: &renewalAuthorizer{}}
	type fixture struct {
		name, cause, operation, message string
		// bridge is the ADE bridge cause the refusal must also record, or empty.
		bridge string
		status int
		body   []byte
		modify func(*SCEPAuthority, *http.Request)
	}
	fixtures := []fixture{
		{name: "path", cause: "scep-path-not-found", status: 404, modify: func(_ *SCEPAuthority, r *http.Request) { r.URL.Path = "/private-path-secret" }},
		{name: "authority", cause: "scep-authority-unavailable", status: 503, modify: func(a *SCEPAuthority, _ *http.Request) { a.Key = nil }},
		{name: "method caps", cause: "scep-method-not-allowed", status: 405, operation: "GetCACaps", modify: func(_ *SCEPAuthority, r *http.Request) { r.URL.RawQuery = "operation=GetCACaps" }},
		{name: "method cert", cause: "scep-method-not-allowed", status: 405, operation: "GetCACert", modify: func(_ *SCEPAuthority, r *http.Request) { r.URL.RawQuery = "operation=GetCACert" }},
		{name: "method pki", cause: "scep-method-not-allowed", status: 405, modify: func(_ *SCEPAuthority, r *http.Request) { r.Method = http.MethodGet }},
		{name: "operation", cause: "scep-operation-unsupported", status: 400, operation: "unknown", modify: func(_ *SCEPAuthority, r *http.Request) { r.URL.RawQuery = "operation=private-operation-secret" }},
		{name: "size", cause: "scep-request-too-large", status: 413, body: bytes.Repeat([]byte("s"), maxSCEPRequestBytes+1)},
		{name: "read", cause: "scep-request-read-failed", status: 400, modify: func(_ *SCEPAuthority, r *http.Request) { r.Body = telemetryReadError{} }},
		{name: "parse", cause: "scep-message-invalid", status: 400, body: []byte("private-invalid-message")},
		{name: "message type", cause: "scep-message-type-unsupported", status: 400, body: unsupported, message: "CertRep"},
		{name: "envelope", cause: "scep-envelope-invalid", status: 400, body: wrongEnvelope, message: "PKCSReq"},
		{name: "key", cause: "scep-key-invalid", status: 400, body: weak, message: "PKCSReq"},
		{name: "challenge unavailable", cause: "scep-challenge-unavailable", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryChallenge{err: errors.New("private-challenge-error")}
		}},
		{name: "challenge rejected", cause: "scep-challenge-rejected", status: 403, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) { a.Challenges = telemetryChallenge{} }},
		{name: "atomic precheck unavailable", cause: "scep-challenge-unavailable", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{err: errors.New("private-challenge-error")}}
		}},
		{name: "atomic precheck rejected", cause: "scep-challenge-rejected", status: 403, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) { a.Challenges = telemetryAtomicChallenge{} }},
		{name: "atomic commit rejected", cause: "scep-challenge-rejected", status: 403, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{accepted: true}}
		}},
		{name: "atomic commit unavailable", cause: "scep-persistence-unavailable", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{accepted: true}, commitErr: errors.New("private-persistence-error")}
		}},
		{name: "identity unavailable", cause: "scep-identity-unavailable", status: 503, body: renewal, message: "RenewalReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Revocations = &renewalAuthorizer{err: ErrIdentityServiceUnavailable}
		}},
		{name: "identity rejected", cause: "scep-identity-unauthorized", status: 403, body: update, message: "UpdateReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Revocations = &renewalAuthorizer{err: errors.New("private-identity-error")}
		}},
		{name: "issuance", cause: "scep-issuance-unavailable", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) { a.Now = func() time.Time { return ca.NotAfter } }},
		{name: "atomic commit bridge expired", cause: "scep-persistence-unavailable", bridge: "bridge-expired", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{accepted: true}, commitErr: telemetryBridgeError{obs.CauseADEEnrolBridgeExpired}}
		}},
		{name: "atomic commit bridge assignment unproven", cause: "scep-persistence-unavailable", bridge: "bridge-assignment-unproven", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{accepted: true}, commitErr: telemetryBridgeError{obs.CauseADEEnrolBridgeAssignmentUnproven}}
		}},
		{name: "atomic commit wrapped bridge cause", cause: "scep-persistence-unavailable", bridge: "bridge-device-retired", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{accepted: true}, commitErr: identityRefused(obs.StepADEEnrolCommit, obs.CauseADEEnrolBridgeDeviceRetired)}
		}},
		{name: "atomic commit non-bridge cause records none", cause: "scep-persistence-unavailable", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Challenges = telemetryAtomicChallenge{telemetryChallenge: telemetryChallenge{accepted: true}, commitErr: telemetryBridgeError{obs.CauseADEEnrolMachineInfoChain}}
		}},
		{name: "renewal bridge lifecycle mismatch", cause: "scep-persistence-unavailable", bridge: "bridge-lifecycle-mismatch", status: 503, body: renewal, message: "RenewalReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Recorder = telemetryBridgeStore{telemetryBridgeError{obs.CauseADEEnrolBridgeLifecycleMismatch}}
		}},
		{name: "renewal bridge schema unavailable", cause: "scep-persistence-unavailable", bridge: "bridge-schema-unavailable", status: 503, body: renewal, message: "RenewalReq", modify: func(a *SCEPAuthority, _ *http.Request) {
			a.Recorder = telemetryBridgeStore{telemetryBridgeError{obs.CauseADEEnrolBridgeSchemaUnavailable}}
		}},
		{name: "persistence", cause: "scep-persistence-unavailable", status: 503, body: raw, message: "PKCSReq", modify: func(a *SCEPAuthority, _ *http.Request) { a.Recorder = telemetryIdentityStore{} }},
		{name: "renewal persistence", cause: "scep-persistence-unavailable", status: 503, body: renewal, message: "RenewalReq", modify: func(a *SCEPAuthority, _ *http.Request) { a.Recorder = telemetryIdentityStore{} }},
	}
	for _, f := range fixtures {
		t.Run(f.name, func(t *testing.T) {
			exports := obstest.NewCapture(t)
			logger := obs.NewLogger(slog.LevelInfo)
			gateway, err := obs.NewGateway(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo})
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation&challenge=private-query-challenge", bytes.NewReader(f.body))
			r.Header.Set("Mdm-Signature", "private-signature")
			r.Header.Set("X-Device-UDID", "private-udid")
			r.Header.Set("X-Device-IMEI", "private-imei")
			authority := base
			if f.modify != nil {
				f.modify(&authority, r)
			}
			ctx, server := gateway.RequestStarted(obs.WithLogger(r.Context(), logger), obs.Method(r.Method), r.URL.Path, "server-minted-id")
			r = r.WithContext(ctx)
			response := httptest.NewRecorder()
			authority.ServeHTTP(response, r)
			if response.Code != f.status {
				t.Fatalf("status = %d want %d", response.Code, f.status)
			}
			gateway.RequestCompleted(ctx, obs.RequestEvent{Method: obs.Method(r.Method), Route: obs.Route("/mdm/v1/scep"), StatusCode: response.Code, Duration: time.Millisecond, Vocabulary: routeFixtureVocabulary()})
			server.End()
			child := exports.Refusal(t, "mdm-scep", f.cause, f.status)
			if child.Parent.SpanID() != server.SpanContext().SpanID() {
				t.Fatal("refusal not a child of actual server span")
			}
			attrs := attribute.NewSet(child.Attributes...)
			operation, message := f.operation, f.message
			if operation == "" {
				operation = "PKIOperation"
			}
			if message == "" {
				message = "unknown"
			}
			wantFields := map[attribute.Key]string{"brewmdm.scep.operation": operation, "brewmdm.scep.message_type": message}
			if f.bridge != "" {
				wantFields["brewmdm.ade.bridge_cause"] = f.bridge
			} else {
				if _, ok := attrs.Value("brewmdm.ade.bridge_cause"); ok {
					t.Fatal("a refusal not caused by the bridge carries a bridge cause")
				}
				for _, record := range exports.Logs {
					record.WalkAttributes(func(value attribute.KeyValue) bool {
						if value.Key == "brewmdm.ade.bridge_cause" {
							t.Fatal("a log not caused by the bridge carries a bridge cause")
						}
						return true
					})
				}
			}
			for key, want := range wantFields {
				if got, _ := attrs.Value(key); got.AsString() != want {
					t.Fatalf("%s not closed/recorded: %v", key, got)
				}
				found := false
				for _, record := range exports.Logs {
					if record.Body().AsString() != "brewmdm.refusal" {
						continue
					}
					record.WalkAttributes(func(value attribute.KeyValue) bool {
						if value.Key == key && value.Value.AsString() == want {
							found = true
						}
						return true
					})
				}
				if !found {
					t.Fatalf("%s missing from actual refusal log", key)
				}
			}
			obstest.AssertNoLeaks(t, exports.ExportedFields(t), []byte("private-device-serial"), []byte("private-udid"), []byte("private-imei"), []byte("private-enrolment-challenge"), []byte("private-query-challenge"), []byte("private-signature"), []byte("private-path-secret"), []byte("private-operation-secret"), []byte("private-challenge-error"), []byte("private-persistence-error"), []byte("private-read-error"), []byte("private-identity-error"), []byte("private-bridge-error"), ca.Raw, client.Raw, csr.Raw, raw)
		})
	}
}

func routeFixtureVocabulary() *obs.RouteVocabulary {
	v := obs.NewRouteVocabulary([]string{"/mdm/v1/scep"})
	return &v
}

var _ io.ReadCloser = telemetryReadError{}
