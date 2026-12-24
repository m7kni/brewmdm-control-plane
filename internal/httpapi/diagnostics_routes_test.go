package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"
)

type diagnosticsResolverStub struct {
	configuration diagnostics.Configuration
	deviceID      string
	calls         int
}

func (stub *diagnosticsResolverStub) Resolve(_ context.Context, deviceID string) (diagnostics.Configuration, error) {
	stub.calls++
	stub.deviceID = deviceID
	return stub.configuration, nil
}

func TestAgentDiagnosticsConfigurationRoundTripsThroughProtocolCodec(t *testing.T) {
	t.Parallel()
	issuedAt := time.Date(2026, 8, 10, 20, 0, 0, 0, time.UTC)
	resolver := &diagnosticsResolverStub{configuration: diagnostics.Configuration{
		Levels:   diagnostics.Levels{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Error, RootHelper: agentdiagnostics.LevelV1Info},
		IssuedAt: issuedAt, ExpiresAt: issuedAt.Add(time.Hour), Source: diagnostics.SourceDevice,
	}}
	router := chi.NewRouter()
	if err := MountAgentDiagnosticsRoutes(router, AgentDiagnosticsRoutesConfig{Authority: &endpointUpdateAuthority{}, Resolver: resolver}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/agent/v1/diagnostics/configuration", nil)
	request.Header.Set("Authorization", endpointUpdateBearer())
	response := httptest.NewRecorder()

	router.ServeHTTP(response, request)

	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || resolver.calls != 1 || resolver.deviceID != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("status=%d headers=%v resolver=%d device=%q body=%s", response.Code, response.Header(), resolver.calls, resolver.deviceID, response.Body.String())
	}
	decoded, err := agentdiagnostics.DecodeConfigurationV1(response.Body.Bytes())
	if err != nil {
		t.Fatalf("DecodeConfigurationV1() error = %v body=%s", err, response.Body.String())
	}
	want := agentdiagnostics.LevelsV1{Daemon: agentdiagnostics.LevelV1Debug, Containment: agentdiagnostics.LevelV1Error, RootHelper: agentdiagnostics.LevelV1Info}
	wantIssuedAt := uint64(issuedAt.Unix())                 // #nosec G115 -- fixed contemporary test time.
	wantExpiresAt := uint64(issuedAt.Add(time.Hour).Unix()) // #nosec G115 -- fixed contemporary test time.
	if decoded.Levels != want || decoded.IssuedAt != wantIssuedAt || decoded.ExpiresAt != wantExpiresAt {
		t.Fatalf("decoded configuration = %#v", decoded)
	}
}

type ownerDiagnosticsServiceStub struct {
	setFleetCalls  int
	setDeviceCalls int
	setGroupCalls  int
	lastSeconds    uint64
	setError       error
}

func (*ownerDiagnosticsServiceStub) ListOverrides(context.Context, auth.Session, string, string) (diagnostics.OverridePage, error) {
	return diagnostics.OverridePage{Groups: []diagnostics.OverrideEntry{}, Devices: []diagnostics.OverrideEntry{}}, nil
}

func (stub *ownerDiagnosticsServiceStub) SetFleet(_ context.Context, _ auth.Session, _ diagnostics.Levels, seconds uint64) error {
	stub.setFleetCalls++
	stub.lastSeconds = seconds
	return stub.setError
}
func (stub *ownerDiagnosticsServiceStub) SetDevice(_ context.Context, _ auth.Session, _ string, _ diagnostics.Levels, seconds uint64) error {
	stub.setDeviceCalls++
	stub.lastSeconds = seconds
	return stub.setError
}
func (stub *ownerDiagnosticsServiceStub) SetGroup(_ context.Context, _ auth.Session, _ string, _ diagnostics.Levels, seconds uint64) error {
	stub.setGroupCalls++
	stub.lastSeconds = seconds
	return stub.setError
}
func (*ownerDiagnosticsServiceStub) ClearFleet(context.Context, auth.Session) error { return nil }
func (*ownerDiagnosticsServiceStub) ClearDevice(context.Context, auth.Session, string) error {
	return nil
}
func (*ownerDiagnosticsServiceStub) ClearGroup(context.Context, auth.Session, string) error {
	return nil
}
func (*ownerDiagnosticsServiceStub) Fleet(context.Context, auth.Session) (diagnostics.Configuration, error) {
	return diagnostics.Configuration{}, nil
}
func (*ownerDiagnosticsServiceStub) Device(context.Context, auth.Session, string) (diagnostics.Configuration, error) {
	return diagnostics.Configuration{}, nil
}
func (*ownerDiagnosticsServiceStub) Group(context.Context, auth.Session, string) (diagnostics.Configuration, error) {
	return diagnostics.Configuration{}, nil
}

func TestOwnerDiagnosticsRejectsOutOfRangeExpiryAndIdempotencyKey(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	service := &ownerDiagnosticsServiceStub{setError: diagnostics.ErrInvalidInput}
	router := chi.NewRouter()
	if err := MountOwnerDiagnosticsRoutes(router, OwnerDiagnosticsRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service:  service, ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	for _, seconds := range []string{"0", "86401"} {
		request := ownerEndpointUpdateRequest(http.MethodPut, "/api/v1/diagnostics-levels", `{"levels":{"daemon":"debug","containment":"info","rootHelper":"error"},"expiresInSeconds":`+seconds+`}`)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("expiry %s response=%d body=%s", seconds, response.Code, response.Body.String())
		}
	}
	if service.setFleetCalls != 2 {
		t.Fatalf("set fleet calls=%d", service.setFleetCalls)
	}
	request := ownerEndpointUpdateRequest(http.MethodPut, "/api/v1/diagnostics-levels", `{"levels":{"daemon":"debug","containment":"info","rootHelper":"error"},"expiresInSeconds":3600}`)
	request.Header.Set("Idempotency-Key", "owner-routes-reject-this")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || service.setFleetCalls != 2 {
		t.Fatalf("idempotency response=%d calls=%d body=%s", response.Code, service.setFleetCalls, response.Body.String())
	}
}

func TestOwnerDiagnosticsAcceptsGroupTarget(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	service := &ownerDiagnosticsServiceStub{}
	router := chi.NewRouter()
	if err := MountOwnerDiagnosticsRoutes(router, OwnerDiagnosticsRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service:  service, ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	request := ownerEndpointUpdateRequest(http.MethodPut, "/api/v1/device-groups/33333333-3333-4333-8333-333333333333/diagnostics-levels", `{"levels":{"daemon":"debug","containment":"info","rootHelper":"error"},"expiresInSeconds":3600}`)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || service.setGroupCalls != 1 || service.lastSeconds != 3600 {
		t.Fatalf("response=%d calls=%d seconds=%d body=%s", response.Code, service.setGroupCalls, service.lastSeconds, response.Body.String())
	}
}

func TestOwnerDiagnosticsOverrideListIsScopedAndRejectsUnknownQuery(t *testing.T) {
	t.Parallel()
	session := auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: auth.GeneralSession}
	router := chi.NewRouter()
	if err := MountOwnerDiagnosticsRoutes(router, OwnerDiagnosticsRoutesConfig{
		Sessions: ownerEndpointUpdateSessionFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) { return session, nil }),
		Service:  &ownerDiagnosticsServiceStub{}, ExpectedOrigin: ownerEndpointUpdateTestOrigin,
	}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path   string
		status int
	}{
		{"/api/v1/diagnostics-levels/overrides", http.StatusOK},
		{"/api/v1/diagnostics-levels/overrides?groupAfter=11111111-1111-4111-8111-111111111111", http.StatusOK},
		{"/api/v1/diagnostics-levels/overrides?groupAfter=bad", http.StatusBadRequest},
		{"/api/v1/diagnostics-levels/overrides?unknown=true", http.StatusBadRequest},
	} {
		request := ownerEndpointUpdateRequest(http.MethodGet, test.path, "")
		request.Header.Del("Content-Type")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Fatalf("%s: status=%d body=%s", test.path, response.Code, response.Body.String())
		}
		if test.status == http.StatusOK && (response.Header().Get("Cache-Control") != "no-store" || response.Body.String() == "") {
			t.Fatalf("%s: missing no-store JSON", test.path)
		}
	}
}
