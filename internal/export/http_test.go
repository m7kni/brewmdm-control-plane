package export

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type exportSessionStub struct {
	err     error
	allowed map[authz.Capability]bool
	calls   []authz.Capability
}

func (stub *exportSessionStub) AuthorizeReportRequest(_ *http.Request, capability authz.Capability) (auth.Session, error) {
	stub.calls = append(stub.calls, capability)
	if stub.err != nil {
		return auth.Session{}, stub.err
	}
	if !stub.allowed[capability] {
		return auth.Session{}, auth.ErrSessionUnavailable
	}
	return auth.Session{ID: "11111111-1111-4111-8111-111111111111", UserID: "22222222-2222-4222-8222-222222222222", Scope: authz.GeneralSession}, nil
}

type exportHTTPServiceStub struct {
	job         Job
	items       []HistoryItem
	createCalls int
	listCalls   int
	openCalls   int
	openActor   string
}

func (stub *exportHTTPServiceStub) Create(context.Context, string, string, Model) (Job, error) {
	stub.createCalls++
	return stub.job, nil
}
func (stub *exportHTTPServiceStub) Describe(context.Context, string) (Job, error) {
	return stub.job, nil
}
func (stub *exportHTTPServiceStub) List(context.Context) ([]HistoryItem, error) {
	stub.listCalls++
	return stub.items, nil
}
func (stub *exportHTTPServiceStub) Open(_ context.Context, actor, _, _ string) (Artifact, error) {
	stub.openCalls++
	stub.openActor = actor
	return Artifact{WriteTo: func(context.Context, io.Writer) error { return nil }}, nil
}

func TestListReturnsOnlyModelsAuthorizedForTheCurrentSession(t *testing.T) {
	sessions := &exportSessionStub{allowed: map[authz.Capability]bool{authz.FleetRead: true, authz.PolicyRead: true}}
	service := &exportHTTPServiceStub{items: []HistoryItem{
		{ID: "33333333-3333-4333-8333-333333333333", Model: Devices, State: Available},
		{ID: "44444444-4444-4444-8444-444444444444", Model: PolicyRevisions, State: Available},
		{ID: "55555555-5555-4555-8555-555555555555", Model: OperationsOutcomes, State: Available},
	}}
	router := exportTestRouter(t, sessions, service)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/exports", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || service.listCalls != 1 || strings.Contains(response.Body.String(), "operations-outcomes") || !strings.Contains(response.Body.String(), "policy-revisions") {
		t.Fatalf("status=%d lists=%d body=%s", response.Code, service.listCalls, response.Body.String())
	}
}

func TestCreateEnforcesTheNamedModelsInteractiveCapability(t *testing.T) {
	sessions := &exportSessionStub{allowed: map[authz.Capability]bool{authz.FleetRead: true}}
	service := &exportHTTPServiceStub{}
	router := exportTestRouter(t, sessions, service)
	request := httptest.NewRequest(http.MethodPost, "/api/v1/exports", strings.NewReader(`{"model":"operations-outcomes"}`))
	addExportCreateHeaders(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || service.createCalls != 0 || len(sessions.calls) != 2 || sessions.calls[0] != authz.FleetRead || sessions.calls[1] != authz.OperationsRead {
		t.Fatalf("status=%d creates=%d capability calls=%v", response.Code, service.createCalls, sessions.calls)
	}
}

func TestDownloadReauthorizesAgainstTheStoredModelBeforeOpeningContent(t *testing.T) {
	sessions := &exportSessionStub{allowed: map[authz.Capability]bool{authz.FleetRead: true}}
	service := &exportHTTPServiceStub{job: Job{ID: "33333333-3333-4333-8333-333333333333", Model: PolicyRevisions}}
	router := exportTestRouter(t, sessions, service)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/exports/33333333-3333-4333-8333-333333333333/json", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized || service.openCalls != 0 || len(sessions.calls) != 2 || sessions.calls[1] != authz.PolicyRead {
		t.Fatalf("status=%d opens=%d capability calls=%v", response.Code, service.openCalls, sessions.calls)
	}
}

func TestScopedComplianceDownloadReturnsNotFoundWhenReportsReadIsDenied(t *testing.T) {
	const exportID = "33333333-3333-4333-8333-333333333333"
	sessions := &exportSessionStub{allowed: map[authz.Capability]bool{authz.FleetRead: true}}
	service := &exportHTTPServiceStub{job: Job{ID: exportID, Model: CompliancePostureDevices}}
	router := exportTestRouter(t, sessions, service)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/exports/"+exportID+"/json", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || service.openCalls != 0 || len(sessions.calls) != 2 || sessions.calls[0] != authz.FleetRead || sessions.calls[1] != authz.ReportsRead {
		t.Fatalf("status=%d opens=%d capability calls=%v, want not found, no opens and FleetRead then ReportsRead", response.Code, service.openCalls, sessions.calls)
	}
}

func TestDownloadAuditsAsTheAuthorizedRequester(t *testing.T) {
	sessions := &exportSessionStub{allowed: map[authz.Capability]bool{authz.FleetRead: true}}
	service := &exportHTTPServiceStub{job: Job{ID: "33333333-3333-4333-8333-333333333333", Model: Devices}}
	router := exportTestRouter(t, sessions, service)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/exports/33333333-3333-4333-8333-333333333333/json", nil)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || service.openCalls != 1 || service.openActor != "22222222-2222-4222-8222-222222222222" {
		t.Fatalf("status=%d opens=%d actor=%q", response.Code, service.openCalls, service.openActor)
	}
}

func TestScopedComplianceExportRefusesEitherRightMissingAtCreate(t *testing.T) {
	for _, right := range []authz.Capability{authz.FleetRead, authz.ReportsRead} {
		t.Run(string(right), func(t *testing.T) {
			sessions := &exportSessionStub{allowed: map[authz.Capability]bool{right: true}}
			service := &exportHTTPServiceStub{}
			router := exportTestRouter(t, sessions, service)
			request := httptest.NewRequest(http.MethodPost, "/api/v1/exports", strings.NewReader(`{"model":"compliance-posture-devices"}`))
			addExportCreateHeaders(request)
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized || service.createCalls != 0 {
				t.Fatalf("status=%d creates=%d, want unauthorised without materialisation", response.Code, service.createCalls)
			}
		})
	}
}

func exportTestRouter(t *testing.T, sessions HTTPSessions, service HTTPService) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://control.example.test"}); err != nil {
		t.Fatal(err)
	}
	return router
}

func addExportCreateHeaders(request *http.Request) {
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://control.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "1234567890abcdef")
}

func TestExportRoutesKeepASessionWhenTheCheckCannotBeMade(t *testing.T) {
	sessions := &exportSessionStub{err: errors.New("session backend")}
	router := exportTestRouter(t, sessions, &exportHTTPServiceStub{})
	for _, path := range []string{"/api/v1/exports", "/api/v1/exports/33333333-3333-4333-8333-333333333333/csv"} {
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
		if response.Code != http.StatusServiceUnavailable {
			t.Errorf("%s answered %d, want 503", path, response.Code)
		}
	}
}
