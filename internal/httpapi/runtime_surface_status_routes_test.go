package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesurfacestatus"
	contract "github.com/m7kni/brewmdm-protocol/go/runtimesurfacestatus"
)

const runtimeSurfaceStatusRouteDeviceID = "11111111-1111-4111-8111-111111111111"

func TestRuntimeSurfaceStatusRouteEnforcesShapeAndAuthenticationBeforeBody(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name          string
		mutate        func(*http.Request)
		authorityErr  error
		authorityID   string
		wantStatus    int
		wantAuthority int
	}{
		{name: "missing content type", mutate: func(request *http.Request) { request.Header.Del("Content-Type") }, wantStatus: http.StatusBadRequest},
		{name: "noncanonical content type", mutate: func(request *http.Request) { request.Header.Set("Content-Type", "application/json; charset=utf-8") }, wantStatus: http.StatusBadRequest},
		{name: "duplicate content type", mutate: func(request *http.Request) { request.Header.Add("Content-Type", "application/json") }, wantStatus: http.StatusBadRequest},
		{name: "content encoding", mutate: func(request *http.Request) { request.Header.Set("Content-Encoding", "identity") }, wantStatus: http.StatusBadRequest},
		{name: "idempotency key", mutate: func(request *http.Request) { request.Header.Set("Idempotency-Key", "unexpected") }, wantStatus: http.StatusBadRequest},
		{name: "query", mutate: func(request *http.Request) { request.URL.RawQuery = "unexpected=true" }, wantStatus: http.StatusBadRequest},
		{name: "empty query", mutate: func(request *http.Request) { request.URL.ForceQuery = true }, wantStatus: http.StatusBadRequest},
		{name: "missing bearer", mutate: func(request *http.Request) { request.Header.Del("Authorization") }, wantStatus: http.StatusUnauthorized},
		{name: "invalid bearer", mutate: func(request *http.Request) { request.Header.Set("Authorization", "Bearer invalid") }, wantStatus: http.StatusUnauthorized},
		{name: "unauthorized session", authorityErr: ErrAgentSessionUnauthorized, wantStatus: http.StatusUnauthorized, wantAuthority: 1},
		{name: "unavailable session", authorityErr: ErrAgentSessionUnavailable, wantStatus: http.StatusServiceUnavailable, wantAuthority: 1},
		{name: "noncanonical device", authorityID: "not-a-device", wantStatus: http.StatusServiceUnavailable, wantAuthority: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authority := &runtimeSurfaceStatusRouteAuthority{deviceID: runtimeSurfaceStatusRouteDeviceID, err: test.authorityErr}
			if test.authorityID != "" {
				authority.deviceID = test.authorityID
			}
			service := &runtimeSurfaceStatusRouteService{}
			router := runtimeSurfaceStatusRouter(t, authority, service)
			body := &runtimeSurfaceStatusReadTrap{}
			request := runtimeSurfaceStatusRequest(body)
			if test.mutate != nil {
				test.mutate(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.wantStatus || authority.calls != test.wantAuthority || service.calls != 0 || body.read {
				t.Fatalf("status=%d authority=%d service=%d bodyRead=%t body=%s", response.Code, authority.calls, service.calls, body.read, response.Body.String())
			}
		})
	}
}

func TestRuntimeSurfaceStatusRouteEnforcesBodyLimitAndReturnsProjection(t *testing.T) {
	t.Parallel()
	reportedAt := time.Date(2026, 8, 29, 20, 0, 0, 0, time.UTC)
	updatedAt := reportedAt.Add(time.Second)
	service := &runtimeSurfaceStatusRouteService{result: runtimesurfacestatus.Result{Status: "committed", Current: runtimesurfacestatus.Current{State: "surfaces-ready", ReportedAt: reportedAt, UpdatedAt: updatedAt}}}
	router := runtimeSurfaceStatusRouter(t, &runtimeSurfaceStatusRouteAuthority{deviceID: runtimeSurfaceStatusRouteDeviceID}, service)
	exact := bytes.Repeat([]byte{'x'}, int(contract.RuntimeSurfaceStatusMaximumDocumentBytesV1))
	request := runtimeSurfaceStatusRequest(bytes.NewReader(exact))
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || service.calls != 1 || !bytes.Equal(service.raw, exact) || response.Header().Get("Cache-Control") != "no-store" || response.Body.String() != `{"runtimeSurfaceStatus":{"reportedAt":"2026-08-29T20:00:00Z","state":"surfaces-ready","updatedAt":"2026-08-29T20:00:01Z"},"status":"committed"}`+"\n" {
		t.Fatalf("exact limit status=%d calls=%d headers=%v raw=%d body=%s", response.Code, service.calls, response.Header(), len(service.raw), response.Body.String())
	}

	service = &runtimeSurfaceStatusRouteService{}
	router = runtimeSurfaceStatusRouter(t, &runtimeSurfaceStatusRouteAuthority{deviceID: runtimeSurfaceStatusRouteDeviceID}, service)
	request = runtimeSurfaceStatusRequest(bytes.NewReader(bytes.Repeat([]byte{'x'}, int(contract.RuntimeSurfaceStatusMaximumDocumentBytesV1)+1)))
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge || service.calls != 0 {
		t.Fatalf("over limit status=%d calls=%d body=%s", response.Code, service.calls, response.Body.String())
	}
}

func TestRuntimeSurfaceStatusRouteMapsServiceOutcomes(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		result     runtimesurfacestatus.Result
		err        error
		wantStatus int
		wantCode   string
	}{
		{name: "invalid", err: runtimesurfacestatus.ErrInvalidInput, wantStatus: http.StatusBadRequest},
		{name: "unauthorized", err: runtimesurfacestatus.ErrUnauthorized, wantStatus: http.StatusUnauthorized},
		{name: "conflict", err: runtimesurfacestatus.ErrConflict, wantStatus: http.StatusConflict, wantCode: "runtime-surface-status-conflict"},
		{name: "unavailable", err: errors.New("private storage failure"), wantStatus: http.StatusServiceUnavailable},
		{name: "invalid result", result: runtimesurfacestatus.Result{Status: "unexpected"}, wantStatus: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			service := &runtimeSurfaceStatusRouteService{result: test.result, err: test.err}
			router := runtimeSurfaceStatusRouter(t, &runtimeSurfaceStatusRouteAuthority{deviceID: runtimeSurfaceStatusRouteDeviceID}, service)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, runtimeSurfaceStatusRequest(bytes.NewBufferString(`{}`)))
			if response.Code != test.wantStatus || service.calls != 1 {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, service.calls, response.Body.String())
			}
			if test.wantCode != "" {
				assertPublicFailure(t, response, test.wantStatus, test.wantCode)
			}
		})
	}
}

func runtimeSurfaceStatusRouter(t *testing.T, authority AgentSessionAuthorizer, service RuntimeSurfaceStatusHTTPService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountRuntimeSurfaceStatusRoutes(router, RuntimeSurfaceStatusRoutesConfig{Authority: authority, Service: service}); err != nil {
		t.Fatal(err)
	}
	return router
}

func runtimeSurfaceStatusRequest(body io.Reader) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/runtime-surface-status", body)
	token := bytes.Repeat([]byte{0x51}, 32)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
	return request
}

type runtimeSurfaceStatusRouteAuthority struct {
	deviceID string
	err      error
	calls    int
}

func (authority *runtimeSurfaceStatusRouteAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	authority.calls++
	return authority.deviceID, authority.err
}

type runtimeSurfaceStatusRouteService struct {
	result runtimesurfacestatus.Result
	err    error
	raw    []byte
	calls  int
}

func (service *runtimeSurfaceStatusRouteService) Report(_ context.Context, _ endpoint.SessionTokenDigest, raw []byte) (runtimesurfacestatus.Result, error) {
	service.calls++
	service.raw = append([]byte(nil), raw...)
	return service.result, service.err
}

type runtimeSurfaceStatusReadTrap struct{ read bool }

func (body *runtimeSurfaceStatusReadTrap) Read([]byte) (int, error) {
	body.read = true
	return 0, io.EOF
}
