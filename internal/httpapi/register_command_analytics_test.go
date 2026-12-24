package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalytics"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/brewcommandtelemetry"
)

func TestCommandAnalyticsRouteAuthenticatesAndRecordsTelemetry(t *testing.T) {
	t.Parallel()
	authority := commandAnalyticsAuthority{}
	reporter := &commandAnalyticsReporter{}
	router := chi.NewRouter()
	if err := registerCommandAnalyticsRoutes(router, &CommandAnalyticsRoutesConfig{Authority: authority, Reporter: reporter}); err != nil {
		t.Fatal(err)
	}
	body, err := brewcommandtelemetry.EncodeV1(brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z", Truncated: true, Counters: []brewcommandtelemetry.CounterV1{{Subcommand: brewcommandtelemetry.BrewSubcommandV1Install, ArgumentShape: brewcommandtelemetry.BrewArgumentShapeV1SinglePackage, InvocationCount: 1, LastRunAt: "2026-08-14T10:04:00Z"}}})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/command-analytics", body)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent || reporter.device != "39cb4e72-73b6-4094-82cf-634a5febeeec" || !reporter.telemetry.Truncated {
		t.Fatalf("status=%d reporter=%#v", response.Code, reporter)
	}
}

func TestUserOriginRoutePreservesAgentAuthorityFailureClassification(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := registerCommandAnalyticsRoutes(router, &CommandAnalyticsRoutesConfig{Authority: commandAnalyticsErrorAuthority{}, Reporter: &commandAnalyticsReporter{}, UserOriginReporter: &commandAnalyticsUserOriginReporter{}}); err != nil {
		t.Fatal(err)
	}
	body, err := brewcommandtelemetry.EncodeV1(brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	request, _ := agentCatalogueRequest(http.MethodPost, "/agent/v1/command-analytics/user-origin", body)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
}

func TestUserOriginRoutesReturnEmptyConflictWhenOwnerDisabled(t *testing.T) {
	t.Parallel()
	reporter := &commandAnalyticsUserOriginReporter{err: commandanalytics.ErrUserOriginDisabled}
	router := chi.NewRouter()
	if err := registerCommandAnalyticsRoutes(router, &CommandAnalyticsRoutesConfig{Authority: commandAnalyticsAuthority{}, Reporter: &commandAnalyticsReporter{}, UserOriginReporter: reporter}); err != nil {
		t.Fatal(err)
	}
	telemetry, err := brewcommandtelemetry.EncodeV1(brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		method string
		path   string
		body   []byte
	}{
		{method: http.MethodPost, path: "/agent/v1/command-analytics/user-origin", body: telemetry},
		{method: http.MethodPut, path: "/agent/v1/command-analytics/user-origin/status", body: []byte(`{"status":"available"}`)},
	} {
		req, _ := agentCatalogueRequest(request.method, request.path, request.body)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != http.StatusConflict || response.Body.Len() != 0 {
			t.Fatalf("%s %s status=%d body=%q", request.method, request.path, response.Code, response.Body.String())
		}
	}
}

func TestCommandAnalyticsOpenAPIAdvertisesExactUserOriginAgentPaths(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addCommandAnalyticsOpenAPI(document, &CommandAnalyticsRoutesConfig{UserOriginReporter: &commandAnalyticsUserOriginReporter{}})
	paths := document["paths"].(map[string]any)
	if _, ok := paths["/agent/v1/command-analytics/user-origin"].(map[string]any)["post"]; !ok {
		t.Fatal("user-origin POST missing")
	}
	if _, ok := paths["/agent/v1/command-analytics/user-origin/status"].(map[string]any)["put"]; !ok {
		t.Fatal("user-origin status PUT missing")
	}
}

type commandAnalyticsAuthority struct{}

func (commandAnalyticsAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "39cb4e72-73b6-4094-82cf-634a5febeeec", nil
}

type commandAnalyticsErrorAuthority struct{}

func (commandAnalyticsErrorAuthority) Authorize(context.Context, endpoint.SessionTokenDigest) (string, error) {
	return "", errors.New("database unavailable")
}

func TestCommandAnalyticsRoutesRefuseADeviceRevokedDuringTheReport(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := registerCommandAnalyticsRoutes(router, &CommandAnalyticsRoutesConfig{Authority: commandAnalyticsAuthority{},
		Reporter:           &commandAnalyticsReporter{err: commandanalytics.ErrDeviceInactive},
		UserOriginReporter: &commandAnalyticsUserOriginReporter{err: commandanalytics.ErrDeviceInactive}}); err != nil {
		t.Fatal(err)
	}
	telemetry, err := brewcommandtelemetry.EncodeV1(brewcommandtelemetry.TelemetryV1{HashRevision: brewcommandtelemetry.HashRevisionV1, WindowStartedAt: "2026-08-14T10:00:00Z", WindowEndedAt: "2026-08-14T10:05:00Z"})
	if err != nil {
		t.Fatal(err)
	}
	for _, request := range []struct {
		method string
		path   string
		body   []byte
	}{
		{method: http.MethodPost, path: "/agent/v1/command-analytics", body: telemetry},
		{method: http.MethodPost, path: "/agent/v1/command-analytics/user-origin", body: telemetry},
		{method: http.MethodPut, path: "/agent/v1/command-analytics/user-origin/status", body: []byte(`{"status":"available"}`)},
	} {
		req, _ := agentCatalogueRequest(request.method, request.path, request.body)
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s %s status=%d body=%q", request.method, request.path, response.Code, response.Body.String())
		}
	}
}

type commandAnalyticsReporter struct {
	err       error
	device    string
	telemetry brewcommandtelemetry.TelemetryV1
}

func (r *commandAnalyticsReporter) Record(_ context.Context, device string, telemetry brewcommandtelemetry.TelemetryV1) error {
	r.device = device
	r.telemetry = telemetry
	return r.err
}

type commandAnalyticsUserOriginReporter struct{ err error }

func (r *commandAnalyticsUserOriginReporter) RecordUserOrigin(context.Context, string, brewcommandtelemetry.TelemetryV1) error {
	return r.err
}
func (r *commandAnalyticsUserOriginReporter) RecordUserOriginStatus(context.Context, string, commandanalytics.UserOriginStatus) error {
	return r.err
}
