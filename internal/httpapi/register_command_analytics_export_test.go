package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
)

type commandAnalyticsExportSessionStub struct{ capability authz.Capability }

func (stub *commandAnalyticsExportSessionStub) AuthorizeReportRequest(_ *http.Request, capability authz.Capability) (auth.Session, error) {
	stub.capability = capability
	return auth.Session{ID: "760bc28a-74c1-44ae-98c0-5b345fa8c56e", UserID: "7fa55824-4251-4bd9-99a8-e087c293e474", Scope: auth.GeneralSession}, nil
}

type commandAnalyticsExportServiceStub struct{ actor string }

func (stub *commandAnalyticsExportServiceStub) Export(_ context.Context, actor string, _ commandanalyticsexport.Scope, _ commandanalyticsexport.Format) (commandanalyticsexport.Artifact, error) {
	stub.actor = actor
	return commandanalyticsexport.Artifact{ID: "5a33abf4-14a7-4e75-ad4e-c0e562a5753d", Format: commandanalyticsexport.JSON, Content: []byte(`{"truncated":true}`), ContentType: "application/json", RowCount: 1, MaximumRows: 1, Truncated: true, EvidenceDigest: strings.Repeat("a", 64), CreatedAt: time.Date(2026, 8, 14, 10, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 8, 15, 10, 0, 0, 0, time.UTC)}, nil
}

func TestCommandAnalyticsExportRouteRequiresCommandsReadAndReturnsDisclosedArtifact(t *testing.T) {
	t.Parallel()
	sessions, service := &commandAnalyticsExportSessionStub{}, &commandAnalyticsExportServiceStub{}
	router := chi.NewRouter()
	if err := registerCommandAnalyticsExportRoutes(router, &CommandAnalyticsExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/command-analytics/exports", strings.NewReader(`{"format":"json","scope":{"deviceIds":["7fa55824-4251-4bd9-99a8-e087c293e474"]}}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || sessions.capability != authz.CommandsRead || service.actor != "7fa55824-4251-4bd9-99a8-e087c293e474" {
		t.Fatalf("response=%d capability=%q actor=%q body=%s", response.Code, sessions.capability, service.actor, response.Body.String())
	}
	if response.Header().Get("X-BrewMDM-Command-Analytics-Truncated") != "true" || response.Header().Get("X-BrewMDM-Command-Analytics-Evidence-Digest") == "" || !strings.Contains(response.Body.String(), `"truncated":true`) {
		t.Fatalf("artifact disclosure headers=%v body=%s", response.Header(), response.Body.String())
	}
}
