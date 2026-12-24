package checkin

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkinlimits"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
)

type readCeilingVerifier struct {
	calls int
	bytes int
}

func (verifier *readCeilingVerifier) VerifyRequest(_ *http.Request, body []byte) (*x509.Certificate, error) {
	verifier.calls++
	verifier.bytes = len(body)
	return nil, ErrUnauthenticated
}

// The verifier intentionally refuses authentication: this proves the real HTTP
// transport read boundary, not successful signature or enrolment authority.
func TestHandlerUsesSharedReadCeiling(t *testing.T) {
	maximum := checkinlimits.MaximumMessageBytes()
	for _, size := range []int{maximum, maximum + 1} {
		verifier := &readCeilingVerifier{}
		request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(bytes.Repeat([]byte{'x'}, size)))
		response := httptest.NewRecorder()
		NewHandler(HandlerConfig{Verifier: verifier, Service: &recordingService{}}).ServeHTTP(response, request)
		wantCalls := 0
		if size == maximum {
			wantCalls = 1
		}
		if response.Code != http.StatusBadRequest || verifier.calls != wantCalls || (wantCalls == 1 && verifier.bytes != maximum) {
			t.Fatalf("shared ceiling=%d body=%d status=%d verifierCalls=%d verifierBytes=%d wantCalls=%d", maximum, size, response.Code, verifier.calls, verifier.bytes, wantCalls)
		}
	}
}

type recordingService struct {
	authenticates int
	tokenUpdates  int
}

func (service *recordingService) Authenticate(context.Context, *mdm.Authenticate) error {
	service.authenticates++
	return nil
}

func (service *recordingService) TokenUpdate(context.Context, *mdm.TokenUpdate) error {
	service.tokenUpdates++
	return nil
}

type legacyOnlyCheckOutService struct{ calls int }

func (*legacyOnlyCheckOutService) AuthorizeCertificate(context.Context, *x509.Certificate, *mdm.Enrollment) error {
	return nil
}
func (s *legacyOnlyCheckOutService) CheckOut(context.Context, *mdm.CheckOut) error {
	s.calls++
	return nil
}

func TestHandlerNeverFallsBackToCertificateFreeCheckOut(t *testing.T) {
	service := &legacyOnlyCheckOutService{}
	body, err := plist.Marshal(&mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: "legacy-only"}, MessageType: mdm.MessageType{MessageType: "CheckOut"}})
	if err != nil {
		t.Fatal(err)
	}
	writer := httptest.NewRecorder()
	NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: service}).ServeHTTP(writer, httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body)))
	if service.calls != 0 || writer.Code != 200 || writer.Body.Len() != 0 {
		t.Fatalf("unsupported CheckOut invoked legacy mutation: calls=%d status=%d body=%q", service.calls, writer.Code, writer.Body.String())
	}
}

func TestHandlerSimulatorReachesAuthenticateAndTokenUpdate(t *testing.T) {
	service := NewMemoryService()
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	handler := NewHandler(HandlerConfig{Verifier: verifier, Service: service})
	server := httptest.NewServer(handler)
	defer server.Close()

	transport := simulatorTransport(t, server)
	deviceID := "simulator-device"
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "Authenticate"}, Topic: "com.apple.mgmt.test-fixture"}
	if status := sendCheckin(t, transport, authenticate); status != http.StatusOK {
		t.Fatalf("Authenticate status = %d", status)
	}
	token := tokenUpdate(t, deviceID)
	token.MessageType = mdm.MessageType{MessageType: "TokenUpdate"}
	if status := sendCheckin(t, transport, token); status != http.StatusOK {
		t.Fatalf("TokenUpdate status = %d", status)
	}
	state, ok := service.Enrolment(deviceID)
	if !ok || !state.Enabled || state.TokenUpdateTally != 1 || !service.HasCertificate(deviceID) {
		t.Fatalf("enrolment state = %#v, %v; want enabled after first TokenUpdate", state, ok)
	}
}

func simulatorTransport(t *testing.T, server *httptest.Server) *protocol.Transport {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test MDM simulator"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	encoded, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return protocol.NewTransport(
		protocol.WithSignMessage(),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }),
		protocol.WithMDMURLs(server.URL+"/mdm/v1/connect", server.URL+"/mdm/v1/checkin"),
		protocol.WithClient(server.Client()),
	)
}

func sendCheckin(t *testing.T, transport *protocol.Transport, message any) int {
	status, _ := sendCheckinResponse(t, transport, message)
	return status
}

func sendCheckinResponse(t *testing.T, transport *protocol.Transport, message any) (int, []byte) {
	t.Helper()
	body, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	response, err := transport.DoCheckIn(context.Background(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	responseBody, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, responseBody
}

func TestInactivityThresholdIsOneWeek(t *testing.T) {
	now := time.Date(2026, 9, 4, 12, 0, 0, 0, time.UTC)
	if !InactiveSince(now.Add(-InactivityThreshold-time.Nanosecond), now) {
		t.Fatal("expected enrolment older than documented threshold to be inactive")
	}
	if InactiveSince(now.Add(-InactivityThreshold), now) {
		t.Fatal("threshold boundary must not be inactive yet")
	}
}

func TestHandlerSimulatorHandlesRemainingCheckinVariants(t *testing.T) {
	service := NewMemoryService()
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	transport := simulatorTransport(t, server)
	deviceID := "variants-simulator"
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "Authenticate"}, Topic: "com.apple.mgmt.test"}
	if status := sendCheckin(t, transport, authenticate); status != http.StatusOK {
		t.Fatalf("Authenticate status = %d", status)
	}

	set := &mdm.SetBootstrapToken{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "SetBootstrapToken"}, BootstrapToken: mdm.BootstrapToken{BootstrapToken: []byte("escrow")}}
	if status, _ := sendCheckinResponse(t, transport, set); status != http.StatusOK {
		t.Fatalf("SetBootstrapToken status = %d", status)
	}
	get := &mdm.GetBootstrapToken{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "GetBootstrapToken"}}
	if status, body := sendCheckinResponse(t, transport, get); status != http.StatusOK {
		t.Fatalf("GetBootstrapToken = status:%d body:%q", status, body)
	} else {
		var response struct {
			BootstrapToken []byte `plist:"BootstrapToken"`
		}
		if err := plist.Unmarshal(body, &response); err != nil || !bytes.Equal(response.BootstrapToken, []byte("escrow")) {
			t.Fatalf("GetBootstrapToken plist = token:%q error:%v", response.BootstrapToken, err)
		}
	}
	getToken := &mdm.GetToken{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "GetToken"}, TokenServiceType: "com.apple.watch.pairing", TokenParameters: &mdm.TokenParameters{}}
	// The Watch pairing path requires the certificate-bound PostgreSQL
	// implementation. MemoryService's legacy method cannot authorise it.
	if status, body := sendCheckinResponse(t, transport, getToken); status != http.StatusBadRequest || len(body) != 0 {
		t.Fatalf("GetToken = status:%d body:%q", status, body)
	}
	ddm := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "declarations", Data: []byte("DDM")}
	if status, _ := sendCheckinResponse(t, transport, ddm); status != http.StatusOK || !service.HasDDM("declarations") {
		t.Fatalf("DeclarativeManagement status = %d, recorded = %t", status, service.HasDDM("declarations"))
	}
	token := tokenUpdate(t, deviceID)
	token.MessageType = mdm.MessageType{MessageType: "TokenUpdate"}
	if status := sendCheckin(t, transport, token); status != http.StatusOK {
		t.Fatalf("TokenUpdate before CheckOut=%d", status)
	}
	checkout := &mdm.CheckOut{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "CheckOut"}}
	if status, _ := sendCheckinResponse(t, transport, checkout); status != http.StatusOK {
		t.Fatalf("CheckOut status = %d", status)
	}
}

func TestHandlerRejectsDifferentValidSignerForClaimedChannel(t *testing.T) {
	service := NewMemoryService()
	verifier, err := mdmboundary.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(NewHandler(HandlerConfig{Verifier: verifier, Service: service}))
	defer server.Close()
	deviceID := "bound-channel"
	first := simulatorTransport(t, server)
	authenticate := &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: deviceID}, MessageType: mdm.MessageType{MessageType: "Authenticate"}, Topic: "com.apple.mgmt.test"}
	if status := sendCheckin(t, first, authenticate); status != http.StatusOK {
		t.Fatalf("Authenticate status = %d", status)
	}
	second := simulatorTransport(t, server)
	token := tokenUpdate(t, deviceID)
	token.MessageType = mdm.MessageType{MessageType: "TokenUpdate"}
	if status := sendCheckin(t, second, token); status != http.StatusBadRequest {
		t.Fatalf("mismatched signer status = %d; want %d", status, http.StatusBadRequest)
	}
}

func TestAuthenticateClearsQueueAndBootstrapButTokenUpdateKeepsAbsentUnlock(t *testing.T) {
	service := NewMemoryService()
	deviceID := "device-channel"
	initial := tokenUpdate(t, deviceID)
	initial.UnlockToken = []byte("unlock")
	if err := service.TokenUpdate(context.Background(), initial); err != nil {
		t.Fatal(err)
	}
	if err := service.SetBootstrapToken(context.Background(), &mdm.SetBootstrapToken{Enrollment: mdm.Enrollment{UDID: deviceID}, BootstrapToken: mdm.BootstrapToken{}}); err != nil {
		t.Fatal(err)
	}
	service.Queue(deviceID, "queued-command")
	if err := service.Authenticate(context.Background(), &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: deviceID}}); err != nil {
		t.Fatal(err)
	}
	state, ok := service.Enrolment(deviceID)
	if !ok || state.Enabled || state.TokenUpdateTally != 0 || service.QueueLength(deviceID) != 0 || service.HasBootstrapToken(deviceID) {
		t.Fatalf("Authenticate state = %#v, queue = %d, bootstrap = %t", state, service.QueueLength(deviceID), service.HasBootstrapToken(deviceID))
	}
	if err := service.TokenUpdate(context.Background(), tokenUpdate(t, deviceID)); err != nil {
		t.Fatal(err)
	}
	state, _ = service.Enrolment(deviceID)
	if string(state.UnlockToken) != "unlock" {
		t.Fatalf("unlock token = %q; want retained token", state.UnlockToken)
	}
}

func tokenUpdate(t *testing.T, deviceID string) *mdm.TokenUpdate {
	t.Helper()
	message := &mdm.TokenUpdate{
		Enrollment: mdm.Enrollment{UDID: deviceID},
		Push:       mdm.Push{Topic: "com.apple.mgmt.test", PushMagic: "magic"},
	}
	if err := message.SetTokenString("00"); err != nil {
		t.Fatal(err)
	}
	return message
}

func TestHandlerAuthenticationFailureIsBadRequest(t *testing.T) {
	handler := NewHandler(HandlerConfig{Verifier: rejectingVerifier{}, Service: new(recordingService)})
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodPut, "/mdm/v1/checkin", nil))
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d; want %d", recorder.Code, http.StatusBadRequest)
	}
}

func TestHandlerReturnsRetryableStatusWhenAuthenticateIsNotCommitted(t *testing.T) {
	body, err := plist.Marshal(&mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "retry-authenticate"}, MessageType: mdm.MessageType{MessageType: "Authenticate"}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body))
	response := httptest.NewRecorder()
	NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: failingAuthenticateService{}}).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("uncommitted Authenticate status = %d, want %d", response.Code, http.StatusServiceUnavailable)
	}
}

func TestHandlerUsesSetBootstrapTokenAuthorizationBeforeTokenUpdate(t *testing.T) {
	message := &mdm.SetBootstrapToken{
		Enrollment:     mdm.Enrollment{UDID: "bootstrap-before-token"},
		MessageType:    mdm.MessageType{MessageType: "SetBootstrapToken"},
		BootstrapToken: mdm.BootstrapToken{BootstrapToken: []byte("fixture-bootstrap")},
	}
	body, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	service := new(bootstrapBeforeTokenService)
	request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body))
	response := httptest.NewRecorder()
	NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: service}).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("SetBootstrapToken status = %d, want %d", response.Code, http.StatusOK)
	}
	if service.genericAuthorizations != 0 || service.bootstrapAuthorizations != 1 || !service.stored {
		t.Fatalf("authorization and storage = generic:%d bootstrap:%d stored:%t", service.genericAuthorizations, service.bootstrapAuthorizations, service.stored)
	}
}

func TestHandlerCarriesVerifiedCertificateIntoTokenUpdateMutation(t *testing.T) {
	message := tokenUpdate(t, "certificate-aware-token-update")
	message.MessageType = mdm.MessageType{MessageType: "TokenUpdate"}
	body, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	service := new(certificateAwareTokenService)
	request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body))
	response := httptest.NewRecorder()
	NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: service}).ServeHTTP(response, request)

	if response.Code != http.StatusOK {
		t.Fatalf("TokenUpdate status = %d, want %d", response.Code, http.StatusOK)
	}
	if service.authorized == nil || service.mutated == nil || service.authorized != service.mutated {
		t.Fatalf("verified certificate was not carried from authorization into mutation: authorized=%p mutated=%p", service.authorized, service.mutated)
	}
}

func TestOnlyAuditedUnenrolHelperCanWriteUnauthorized(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if filepath.Ext(file) != ".go" || filepath.Base(file) == "handler_test.go" {
			continue
		}
		// #nosec G304 -- files are restricted to package-local Go sources from filepath.Glob above.
		source, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), file, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		var current string
		ast.Inspect(parsed, func(node ast.Node) bool {
			if declaration, ok := node.(*ast.FuncDecl); ok {
				current = declaration.Name.Name
			}
			selector, ok := node.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "StatusUnauthorized" {
				return true
			}
			if current != "AuditedUnenrol" {
				t.Errorf("%s references HTTP 401 outside AuditedUnenrol", file)
			}
			return true
		})
	}
}

type declarativeResponseService struct {
	body        []byte
	contentType string
	err         error
}

func (*declarativeResponseService) AuthorizeCertificate(context.Context, *x509.Certificate, *mdm.Enrollment) error {
	return nil
}

func (service *declarativeResponseService) DeclarativeManagementWithCertificate(_ context.Context, _ *x509.Certificate, _ *mdm.Enrollment, _ string, _ []byte) ([]byte, string, error) {
	return append([]byte(nil), service.body...), service.contentType, service.err
}

func TestDeclarativeManagementUsesOnlyJSON404Or503AndNeverUnenrols(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		service     *declarativeResponseService
		wantStatus  int
		wantBody    string
		contentType string
	}{
		{name: "JSON response", service: &declarativeResponseService{body: []byte(`{"SyncTokens":{}}`), contentType: "application/json"}, wantStatus: http.StatusOK, wantBody: `{"SyncTokens":{}}`, contentType: "application/json"},
		{name: "missing declaration", service: &declarativeResponseService{err: declarative.ErrDeclarationNotFound}, wantStatus: http.StatusNotFound},
		{name: "authentication sentinel from engine", service: &declarativeResponseService{err: ErrUnauthenticated}, wantStatus: http.StatusServiceUnavailable},
		{name: "internal failure", service: &declarativeResponseService{err: errors.New("store unavailable")}, wantStatus: http.StatusServiceUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			message := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: "ddm-device"}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "tokens"}
			body, err := plist.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body))
			response := httptest.NewRecorder()
			NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: test.service}).ServeHTTP(response, request)
			if response.Code != test.wantStatus || response.Code == http.StatusUnauthorized {
				t.Fatalf("DDM status = %d, want %d and never 401", response.Code, test.wantStatus)
			}
			if response.Body.String() != test.wantBody || response.Header().Get("Content-Type") != test.contentType {
				t.Fatalf("DDM response = body:%q content-type:%q", response.Body.String(), response.Header().Get("Content-Type"))
			}
		})
	}
}

func TestStatusReportRefusalIsAnsweredServiceUnavailable(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
		want int
	}{
		{"content refusal", errors.New("declarative status report is missing Errors"), http.StatusServiceUnavailable},
		{"successful control", nil, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := &mdm.DeclarativeManagement{Enrollment: mdm.Enrollment{UDID: "ddm-device"}, MessageType: mdm.MessageType{MessageType: "DeclarativeManagement"}, Endpoint: "status", Data: []byte(`{"StatusItems":{}}`)}
			body, err := plist.Marshal(message)
			if err != nil {
				t.Fatal(err)
			}
			request := httptest.NewRequest(http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body))
			response := httptest.NewRecorder()
			NewHandler(HandlerConfig{Verifier: acceptingVerifier{}, Service: &declarativeResponseService{err: test.err}}).ServeHTTP(response, request)
			if response.Code != test.want {
				t.Fatalf("status = %d, want %d", response.Code, test.want)
			}
		})
	}
}

func TestPostgresServiceWithoutDeclarativeEnginePreservesEmptySuccess(t *testing.T) {
	t.Parallel()
	service := NewPostgresService(nil, nil)
	var typedNil *declarative.PostgresEngine
	service.WithDeclarativeEngine(typedNil)
	body, contentType, err := service.DeclarativeManagement(
		context.Background(),
		&mdm.Enrollment{UDID: "pre-enablement-device"},
		"tokens",
		nil,
	)
	if err != nil || body != nil || contentType != "" {
		t.Fatalf("nil-engine DDM = body:%q content-type:%q error:%v", body, contentType, err)
	}
}

type rejectingVerifier struct{}

func (rejectingVerifier) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return nil, ErrUnauthenticated
}

type acceptingVerifier struct{}

func (acceptingVerifier) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return &x509.Certificate{Raw: []byte("certificate")}, nil
}

type failingAuthenticateService struct{}

func (failingAuthenticateService) AuthenticateWithCertificate(context.Context, *x509.Certificate, *mdm.Authenticate) error {
	return errors.New("database unavailable")
}

type bootstrapBeforeTokenService struct {
	genericAuthorizations   int
	bootstrapAuthorizations int
	stored                  bool
}

type certificateAwareTokenService struct {
	authorized *x509.Certificate
	mutated    *x509.Certificate
}

func (*certificateAwareTokenService) AuthorizeCertificate(context.Context, *x509.Certificate, *mdm.Enrollment) error {
	return errors.New("generic authorization used")
}

func (service *certificateAwareTokenService) AuthorizeTokenUpdate(_ context.Context, certificate *x509.Certificate, _ *mdm.Enrollment) error {
	service.authorized = certificate
	return nil
}

func (service *certificateAwareTokenService) TokenUpdateWithCertificate(_ context.Context, certificate *x509.Certificate, _ *mdm.TokenUpdate) error {
	service.mutated = certificate
	return nil
}

func (service *bootstrapBeforeTokenService) AuthorizeCertificate(context.Context, *x509.Certificate, *mdm.Enrollment) error {
	service.genericAuthorizations++
	return ErrUnauthenticated
}

func (service *bootstrapBeforeTokenService) AuthorizeSetBootstrapToken(context.Context, *x509.Certificate, *mdm.Enrollment) error {
	service.bootstrapAuthorizations++
	return nil
}

func (service *bootstrapBeforeTokenService) SetBootstrapToken(context.Context, *mdm.SetBootstrapToken) error {
	service.stored = true
	return nil
}
