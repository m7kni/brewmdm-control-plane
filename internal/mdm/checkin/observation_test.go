package checkin

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The signature verifier is the process edge. All service collaborators below
// are concrete MemoryService/PostgresService instances, including their errors.
type observationVerifier struct {
	certificate *x509.Certificate
	err         error
}

func (v observationVerifier) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return v.certificate, v.err
}

type observationReadError struct{}

func (observationReadError) Read([]byte) (int, error) {
	return 0, errors.New("private-read-error-marker")
}
func checkinObservationBody(t *testing.T, kind string, extra map[string]any) []byte {
	t.Helper()
	fields := map[string]any{"MessageType": kind, "UDID": "private-udid-marker", "SerialNumber": "private-serial-marker", "IMEI": "private-imei-marker"}
	for k, v := range extra {
		fields[k] = v
	}
	raw, err := plist.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func serveObservedCheckin(ctx context.Context, t *testing.T, config HandlerConfig, body io.Reader, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, target, body).WithContext(ctx)
	request.Header.Set("Mdm-Signature", "private-signature-marker")
	response := httptest.NewRecorder()
	NewHandler(config).ServeHTTP(response, request)
	return response
}
func requireCheckinResponse(t *testing.T, r *httptest.ResponseRecorder, status int) {
	t.Helper()
	if r.Code != status || r.Body.Len() != 0 {
		t.Fatalf("device response changed: status=%d bytes=%d want=%d empty", r.Code, r.Body.Len(), status)
	}
}
func assertCheckinPrivate(t *testing.T, signals *obstest.DeviceSignals, extra ...[]byte) {
	t.Helper()
	seeds := [][]byte{[]byte("private-udid-marker"), []byte("private-serial-marker"), []byte("private-imei-marker"), []byte("private-token-marker"), []byte("private-machineinfo-marker"), []byte("private-signature-marker"), []byte("private-error-marker"), []byte("private-read-error-marker"), []byte("private-query-marker"), []byte("private-path-marker")}
	signals.AssertPrivate(t, append(seeds, extra...)...)
}

func TestCheckinObservationTransportRefusals(t *testing.T) {
	service := NewMemoryService()
	certificate := localCheckinCertificate(t)
	valid := observationVerifier{certificate: certificate}
	cases := []struct {
		name, cause, method, target string
		body                        io.Reader
		verifier                    SignatureVerifier
		service                     any
		status                      int
	}{
		{"missing verifier", "checkin-admission-refused", "PUT", mdmboundary.CheckInPath, nil, nil, service, 400},
		{"missing service", "checkin-admission-refused", "PUT", mdmboundary.CheckInPath, nil, valid, nil, 400},
		{"method", "checkin-admission-refused", "POST", mdmboundary.CheckInPath, nil, valid, service, 400},
		{"path", "checkin-admission-refused", "PUT", "/private-path-marker", nil, valid, service, 400},
		{"query", "checkin-admission-refused", "PUT", mdmboundary.CheckInPath + "?private-query-marker", nil, valid, service, 400},
		{"read", "checkin-body-refused", "PUT", mdmboundary.CheckInPath, observationReadError{}, valid, service, 400},
		{"size", "checkin-body-refused", "PUT", mdmboundary.CheckInPath, io.MultiReader(bytes.NewReader(checkinObservationBody(t, "Authenticate", nil)), bytes.NewReader(bytes.Repeat([]byte{'x'}, checkinlimits.MaximumMessageBytes()+1))), valid, service, 400},
		{"invalid signature", "checkin-signature-refused", "PUT", mdmboundary.CheckInPath, nil, observationVerifier{err: mdmboundary.ErrInvalidMDMSignature}, service, 400},
		{"unauthenticated signature", "checkin-signature-refused", "PUT", mdmboundary.CheckInPath, nil, observationVerifier{err: ErrUnauthenticated}, service, 400},
		{"verifier unavailable", "checkin-signature-unavailable", "PUT", mdmboundary.CheckInPath, nil, observationVerifier{err: errors.New("private-error-marker")}, service, 503},
		{"decode", "checkin-decode-refused", "PUT", mdmboundary.CheckInPath, bytes.NewBufferString("private-machineinfo-marker"), valid, service, 400},
		{"unknown message", "checkin-decode-refused", "PUT", mdmboundary.CheckInPath, bytes.NewReader(checkinObservationBody(t, "private-token-marker", nil)), valid, service, 400},
		{"token validation", "checkin-decode-refused", "PUT", mdmboundary.CheckInPath, bytes.NewReader(checkinObservationBody(t, "GetToken", nil)), valid, service, 400},
		{"unsupported authenticate", "checkin-service-unsupported", "PUT", mdmboundary.CheckInPath, bytes.NewReader(checkinObservationBody(t, "Authenticate", nil)), valid, struct{}{}, 400},
		{"unsupported authorizer", "checkin-service-unsupported", "PUT", mdmboundary.CheckInPath, bytes.NewReader(checkinObservationBody(t, "TokenUpdate", nil)), valid, struct{}{}, 400},
		{"authorization", "checkin-authorization-refused", "PUT", mdmboundary.CheckInPath, bytes.NewReader(checkinObservationBody(t, "TokenUpdate", nil)), valid, service, 400},
		{"service authentication", "checkin-service-unauthenticated", "PUT", mdmboundary.CheckInPath, bytes.NewReader(checkinObservationBody(t, "Authenticate", nil)), observationVerifier{}, service, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			r := serveObservedCheckin(ctx, t, HandlerConfig{Verifier: tc.verifier, Service: tc.service}, tc.body, tc.method, tc.target)
			requireCheckinResponse(t, r, tc.status)
			signals.RequireCauses(t, "mdm-checkin", tc.cause)
			if reason := map[string]string{"size": "too-large", "read": "read-failed"}[tc.name]; reason != "" {
				const key = "brewmdm.mdm.body_refusal"
				signals.RequireSpanField(t, key, reason)
				var logged string
				for _, record := range signals.Records {
					record.WalkAttributes(func(kv attribute.KeyValue) bool {
						if kv.Key == key {
							logged = kv.Value.AsString()
						}
						return true
					})
				}
				if logged != reason {
					t.Fatalf("logged body refusal %q, want %q", logged, reason)
				}
			}
			assertCheckinPrivate(t, signals, certificate.Raw)
		})
	}
}

func TestCheckinObservationConcreteServiceDegradationAndPolicy(t *testing.T) {
	certificate := localCheckinCertificate(t)
	service := NewMemoryService()
	if err := service.AuthenticateWithCertificate(t.Context(), certificate, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "private-udid-marker"}}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"TokenUpdate", "GetToken"} {
		t.Run(kind, func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			// #nosec G101 -- synthetic privacy marker, not a credential.
			raw := checkinObservationBody(t, kind, map[string]any{"TokenServiceType": "com.apple.maid", "TokenParameters": map[string]any{"SecurityToken": "private-token-marker"}})
			r := serveObservedCheckin(ctx, t, HandlerConfig{Verifier: observationVerifier{certificate: certificate}, Service: service}, bytes.NewReader(raw), "PUT", mdmboundary.CheckInPath)
			status, cause := 200, "checkin-service-degraded"
			if kind == "GetToken" {
				status, cause = 400, "checkin-policy-refused"
			}
			requireCheckinResponse(t, r, status)
			if kind == "GetToken" {
				found := false
				for _, scope := range signals.Metrics(t).ScopeMetrics {
					for _, m := range scope.Metrics {
						if m.Name != "brewmdm.mdm.checkin.policy" {
							continue
						}
						sum, ok := m.Data.(metricdata.Sum[int64])
						if !ok || !sum.IsMonotonic {
							t.Fatal("policy metric is not a monotonic counter")
						}
						for _, p := range sum.DataPoints {
							reason, _ := p.Attributes.Value("reason")
							service, _ := p.Attributes.Value("service")
							channel, _ := p.Attributes.Value("channel")
							if p.Attributes.Len() != 3 || p.Value != 1 || reason.AsString() != "policy-refused" || service.AsString() != "maid" || channel.AsString() != "device" {
								t.Fatal("policy metric dimensions changed")
							}
							found = true
						}
					}
				}
				if !found {
					t.Fatal("policy decision never exported")
				}
			}
			signals.RequireCauses(t, "mdm-checkin", cause)
			signals.RequireSpanField(t, "brewmdm.mdm.message_type", kind)
			assertCheckinPrivate(t, signals, raw, certificate.Raw)
		})
	}
}

func TestCheckinObservationPostgresBranches(t *testing.T) {
	h := signerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	service := NewPostgresService(h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	service.WithDeclarativeEngine(declarative.NewPostgresEngine(h.ApplicationPool(), false))
	certificate := localCheckinCertificate(t)
	consumeIssuedIdentity(t, h, certificate, 8191, 0xe1)
	channel := mdm.Enrollment{UDID: "private-udid-marker"}
	if err := service.AuthenticateWithCertificate(ctx, certificate, &mdm.Authenticate{Enrollment: channel}); err != nil {
		t.Fatal(err)
	}
	tokenUpdateRightsChannel(t, service, certificate, channel)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_at,enabled_by) SELECT id,clock_timestamp(),'observation-fixture' FROM mdm_enrolments WHERE normalised_id=$1`, channel.UDID); err != nil {
		t.Fatal(err)
	}
	foreign := localCheckinCertificate(t)
	consumeIssuedIdentity(t, h, foreign, 8191, 0xe2)
	for _, tc := range []struct {
		name                 string
		verified             *x509.Certificate
		declared, identified bool
	}{
		{"verified streamed body", certificate, false, true},
		{"verified declared length", certificate, true, true},
		{"peer certificate only", nil, true, false},
		{"unbound identity", foreign, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runCtx, signals := obstest.CaptureDeviceSignals(ctx, t)
			var enrolment string
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM mdm_enrolments WHERE normalised_id=$1`, channel.UDID).Scan(&enrolment); err != nil {
				t.Fatal(err)
			}
			body := io.MultiReader(bytes.NewReader(checkinObservationBody(t, "Authenticate", nil)), bytes.NewReader(bytes.Repeat([]byte{'x'}, checkinlimits.MaximumMessageBytes()+1)))
			request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, body).WithContext(runCtx)
			if tc.declared {
				request.Body = http.MaxBytesReader(nil, request.Body, 0)
			}
			request.Header.Set("Mdm-Signature", "private-signature-marker")
			request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{certificate}}
			if tc.verified != nil {
				request.TLS.PeerCertificates[0] = tc.verified
				request.TLS.VerifiedChains = [][]*x509.Certificate{{tc.verified}}
			}
			response := httptest.NewRecorder()
			NewHandler(HandlerConfig{Service: service, Verifier: observationVerifier{certificate: certificate}}).ServeHTTP(response, request)
			requireCheckinResponse(t, response, http.StatusBadRequest)
			signals.RequireCauses(t, "mdm-checkin", "checkin-body-refused")
			signals.RequireSpanField(t, "brewmdm.mdm.body_refusal", "too-large")
			for _, span := range signals.Traces.GetSpans() {
				for _, kv := range span.Attributes {
					if kv.Key == "mdm.enrolment.id" {
						t.Fatal("enrolment escaped the log")
					}
				}
			}
			var logged []string
			for _, record := range signals.Records {
				record.WalkAttributes(func(kv attribute.KeyValue) bool {
					if kv.Key == "mdm.enrolment.id" {
						logged = append(logged, kv.Value.AsString())
					}
					return true
				})
			}
			if tc.identified && (len(logged) != 1 || logged[0] != enrolment) || !tc.identified && len(logged) != 0 {
				t.Fatalf("enrolment ids in refusal log = %v, identified = %t", logged, tc.identified)
			}
			assertCheckinPrivate(t, signals, certificate.Raw, foreign.Raw)
		})
	}

	// Fail at the real storage edge after authorization, without fake service
	// errors or changes to transaction/custody behavior in production.
	failAudit := func(t *testing.T) func() {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION observation_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'private-error-marker'; END $$; CREATE TRIGGER observation_fail_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION observation_fail_audit()`); err != nil {
			t.Fatal(err)
		}
		return func() {
			if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER observation_fail_audit ON audit_events; DROP FUNCTION observation_fail_audit()`); err != nil {
				t.Fatal(err)
			}
		}
	}
	cases := []struct {
		name, kind, cause string
		status            int
		extra             map[string]any
		certificate       *x509.Certificate
		cancel            bool
		failAudit         bool
	}{
		{name: "authorization unavailable", kind: "TokenUpdate", cause: "checkin-authorization-unavailable", status: 503, cancel: true},
		{name: "authenticate unavailable", kind: "Authenticate", cause: "checkin-authenticate-unavailable", status: 503, cancel: true},
		{name: "missing declaration", kind: "DeclarativeManagement", cause: "checkin-declaration-not-found", status: 404, extra: map[string]any{"Endpoint": "declaration/configuration/private-token-marker"}},
		{name: "declarative unavailable", kind: "DeclarativeManagement", cause: "checkin-declarative-unavailable", status: 503, extra: map[string]any{"Endpoint": "private-path-marker", "Data": []byte("private-machineinfo-marker")}},
		{name: "return to service unavailable", kind: "ReturnToService", cause: "checkin-return-to-service-unavailable", status: 503, failAudit: true},
		{name: "bootstrap requires custody", kind: "SetBootstrapToken", cause: "checkin-service-unauthenticated", status: 400, extra: map[string]any{"BootstrapToken": []byte("private-token-marker")}},
		{name: "get bootstrap requires custody", kind: "GetBootstrapToken", cause: "checkin-service-unauthenticated", status: 400},
		{name: "foreign lineage", kind: "Authenticate", cause: "checkin-channel-rebind-refused", status: 400, certificate: foreign},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.failAudit {
				undo := failAudit(t)
				defer undo()
			}
			runCtx, signals := obstest.CaptureDeviceSignals(ctx, t)
			if tc.cancel {
				var stop context.CancelFunc
				runCtx, stop = context.WithCancel(runCtx)
				stop()
			}
			cert := tc.certificate
			if cert == nil {
				cert = certificate
			}
			raw := checkinObservationBody(t, tc.kind, tc.extra)
			r := serveObservedCheckin(runCtx, t, HandlerConfig{Verifier: observationVerifier{certificate: cert}, Service: service}, bytes.NewReader(raw), "PUT", mdmboundary.CheckInPath)
			requireCheckinResponse(t, r, tc.status)
			signals.RequireCauses(t, "mdm-checkin", tc.cause)
			signals.RequireSpanField(t, "brewmdm.mdm.message_type", tc.kind)
			assertCheckinPrivate(t, signals, raw, certificate.Raw, foreign.Raw)
		})
	}
}

func TestCheckinObservationDecodedMessageVocabulary(t *testing.T) {
	// Drive each real decoder variant. Service shapes deliberately lack the
	// required methods so decoding is the only operation under test.
	for _, kind := range []string{"Authenticate", "TokenUpdate", "CheckOut", "SetBootstrapToken", "GetBootstrapToken", "GetToken", "UserAuthenticate", "DeclarativeManagement", "ReturnToService"} {
		t.Run(kind, func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			// #nosec G101 -- synthetic privacy marker, not a credential.
			raw := checkinObservationBody(t, kind, map[string]any{"TokenServiceType": "com.apple.maid", "TokenParameters": map[string]any{"SecurityToken": "private-token-marker"}})
			r := serveObservedCheckin(ctx, t, HandlerConfig{Verifier: observationVerifier{}, Service: struct{}{}}, bytes.NewReader(raw), "PUT", mdmboundary.CheckInPath)
			requireCheckinResponse(t, r, 400)
			signals.RequireSpanField(t, "brewmdm.mdm.message_type", kind)
			assertCheckinPrivate(t, signals, raw)
		})
	}
}

// An outside probe sends no signature at all. That is its own cause, below warn;
// an empty signature is still a refused one.
func TestCheckinWithoutASignatureHeaderIsItsOwnCause(t *testing.T) {
	for cause, header := range map[string]http.Header{
		"checkin-signature-missing": {},
		"checkin-signature-refused": {"Mdm-Signature": {""}},
	} {
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, nil).WithContext(ctx)
		request.Header = header
		response := httptest.NewRecorder()
		NewHandler(HandlerConfig{Verifier: observationVerifier{err: mdmboundary.ErrInvalidMDMSignature}, Service: NewMemoryService()}).ServeHTTP(response, request)
		requireCheckinResponse(t, response, http.StatusBadRequest)
		signals.RequireCauses(t, "mdm-checkin", cause)
	}
}
