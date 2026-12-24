package command

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/micromdm/plist"
)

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
func connectObservationBody(t *testing.T, status, command string) []byte {
	t.Helper()
	raw, err := plist.Marshal(map[string]any{"UDID": "private-udid-marker", "Status": status, "CommandUUID": command, "QueryResponses": map[string]any{"SerialNumber": "private-serial-marker", "IMEI": "private-imei-marker", "MachineInfo": []byte("private-machineinfo-marker")}, "ErrorChain": []map[string]any{{"LocalizedDescription": "private-error-marker"}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func serveObservedConnect(ctx context.Context, t *testing.T, config HandlerConfig, body io.Reader, method, target string) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequest(method, target, body).WithContext(ctx)
	request.Header.Set("Mdm-Signature", "private-signature-marker")
	r := httptest.NewRecorder()
	NewHandler(config).ServeHTTP(r, request)
	return r
}
func requireConnectResponse(t *testing.T, r *httptest.ResponseRecorder, status int) {
	t.Helper()
	if r.Code != status || r.Body.Len() != 0 {
		t.Fatalf("device response changed: status=%d bytes=%d want=%d empty", r.Code, r.Body.Len(), status)
	}
}
func assertConnectPrivate(t *testing.T, signals *obstest.DeviceSignals, extra ...[]byte) {
	t.Helper()
	seeds := [][]byte{[]byte("private-udid-marker"), []byte("private-serial-marker"), []byte("private-imei-marker"), []byte("private-machineinfo-marker"), []byte("private-error-marker"), []byte("private-token-marker"), []byte("private-signature-marker"), []byte("private-query-marker"), []byte("private-path-marker"), []byte("private-read-error-marker")}
	signals.AssertPrivate(t, append(seeds, extra...)...)
}

func TestConnectObservationTransportRefusals(t *testing.T) {
	queue := NewPostgresQueue(nil)
	valid := observationVerifier{}
	cases := []struct {
		name, cause, method, target string
		body                        io.Reader
		verifier                    SignatureVerifier
		service                     ProtocolService
		status                      int
	}{
		{"missing verifier", "connect-admission-refused", "PUT", mdmboundary.ConnectPath, nil, nil, queue, 400},
		{"missing service", "connect-admission-refused", "PUT", mdmboundary.ConnectPath, nil, valid, nil, 400},
		{"method", "connect-admission-refused", "POST", mdmboundary.ConnectPath, nil, valid, queue, 400},
		{"path", "connect-admission-refused", "PUT", "/private-path-marker", nil, valid, queue, 400},
		{"query", "connect-admission-refused", "PUT", mdmboundary.ConnectPath + "?private-query-marker", nil, valid, queue, 400},
		{"read", "connect-body-refused", "PUT", mdmboundary.ConnectPath, observationReadError{}, valid, queue, 400},
		{"size", "connect-body-refused", "PUT", mdmboundary.ConnectPath, bytes.NewReader(bytes.Repeat([]byte{'x'}, maximumResultsReadBytes+1)), valid, queue, 400},
		{"invalid signature", "connect-signature-refused", "PUT", mdmboundary.ConnectPath, nil, observationVerifier{err: mdmboundary.ErrInvalidMDMSignature}, queue, 400},
		{"unauthenticated signature", "connect-signature-refused", "PUT", mdmboundary.ConnectPath, nil, observationVerifier{err: ErrUnauthenticated}, queue, 400},
		{"verifier unavailable", "connect-signature-unavailable", "PUT", mdmboundary.ConnectPath, nil, observationVerifier{err: errors.New("private-error-marker")}, queue, 503},
		{"decode", "connect-decode-refused", "PUT", mdmboundary.ConnectPath, bytes.NewBufferString("private-machineinfo-marker"), valid, queue, 400},
		{"empty status", "connect-decode-refused", "PUT", mdmboundary.ConnectPath, bytes.NewReader(connectObservationBody(t, "", "")), valid, queue, 400},
		{"resolution", "connect-resolution-refused", "PUT", mdmboundary.ConnectPath, bytes.NewReader(connectObservationBody(t, "Idle", "")), valid, queue, 400},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			r := serveObservedConnect(ctx, t, HandlerConfig{Verifier: tc.verifier, Service: tc.service}, tc.body, tc.method, tc.target)
			requireConnectResponse(t, r, tc.status)
			signals.RequireCauses(t, "mdm-connect", tc.cause)
			assertConnectPrivate(t, signals)
		})
	}
}

// An outside probe sends no signature at all. That is its own cause, below warn;
// an empty signature is still a refused one.
func TestConnectWithoutASignatureHeaderIsItsOwnCause(t *testing.T) {
	for cause, header := range map[string]http.Header{
		"connect-signature-missing": {},
		"connect-signature-refused": {"Mdm-Signature": {""}},
	} {
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		request := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, nil).WithContext(ctx)
		request.Header = header
		response := httptest.NewRecorder()
		NewHandler(HandlerConfig{Verifier: observationVerifier{err: mdmboundary.ErrInvalidMDMSignature}, Service: NewPostgresQueue(nil)}).ServeHTTP(response, request)
		requireConnectResponse(t, response, http.StatusBadRequest)
		signals.RequireCauses(t, "mdm-connect", cause)
	}
}
