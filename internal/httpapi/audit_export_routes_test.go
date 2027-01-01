package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type auditExportSessionStub struct {
	capability authz.Capability
	request    *http.Request
	userID     string
}

func (stub *auditExportSessionStub) AuthorizeReportRequest(request *http.Request, capability authz.Capability) (auth.Session, error) {
	stub.request, stub.capability = request, capability
	userID := stub.userID
	if userID == "" {
		userID = "7fa55824-4251-4bd9-99a8-e087c293e474"
	}
	return auth.Session{ID: "760bc28a-74c1-44ae-98c0-5b345fa8c56e", UserID: userID, Scope: auth.GeneralSession}, nil
}

type auditExportServiceStub struct {
	actor          string
	openActor      string
	items          []auditexport.HistoryItem
	timelineQuery  auditexport.TimelineQuery
	emergencyEvent string
	emergencyErr   error
}

func (stub *auditExportServiceStub) Export(_ context.Context, actor string, _ auditexport.Scope, _ auditexport.Format) (auditexport.Artifact, error) {
	stub.actor = actor
	return auditexport.Artifact{ID: "5a33abf4-14a7-4e75-ad4e-c0e562a5753d", Format: auditexport.JSON, Content: []byte(`{"truncated":true}`), ContentType: "application/json", RowCount: 1, MaximumRows: 1, Truncated: true, EvidenceDigest: strings.Repeat("a", 64), CreatedAt: time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC), ExpiresAt: time.Date(2026, 8, 13, 10, 0, 0, 0, time.UTC)}, nil
}
func (stub *auditExportServiceStub) List(context.Context) ([]auditexport.HistoryItem, error) {
	return stub.items, nil
}
func (stub *auditExportServiceStub) Open(_ context.Context, actor, _ string) (auditexport.Artifact, error) {
	stub.openActor = actor
	return auditexport.Artifact{ID: "5a33abf4-14a7-4e75-ad4e-c0e562a5753d", Format: auditexport.JSON, Content: []byte(`{}`), ContentType: "application/json", CreatedAt: time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC)}, nil
}
func (stub *auditExportServiceStub) EventTypes() []string {
	return []string{"endpoint.enrolled", "export.downloaded"}
}
func (*auditExportServiceStub) People(context.Context, string) ([]auditexport.PersonOption, error) {
	return []auditexport.PersonOption{{ID: "7fa55824-4251-4bd9-99a8-e087c293e474", Name: "Fixture Auditor"}}, nil
}
func (stub *auditExportServiceStub) Timeline(_ context.Context, query auditexport.TimelineQuery) (auditexport.TimelinePage, error) {
	stub.timelineQuery = query
	return auditexport.TimelinePage{Items: []auditexport.TimelineEvent{{ID: "5a33abf4-14a7-4e75-ad4e-c0e562a5753d", EventType: "device.enrollment.approved"}}}, nil
}

func (*auditExportServiceStub) OpenEmergencyAccess(context.Context, auth.Session) (auditexport.EmergencyAccessPage, error) {
	return auditexport.EmergencyAccessPage{Events: []auditexport.EmergencyAccessEvent{}}, nil
}

func (stub *auditExportServiceStub) AcknowledgeEmergencyAccess(_ context.Context, _ auth.Session, eventID string) error {
	stub.emergencyEvent = eventID
	return stub.emergencyErr
}

func TestEmergencyAcknowledgementRouteBindsExactEventAndBrowserOrigin(t *testing.T) {
	t.Parallel()
	const origin = "https://console.example.test"
	const eventID = "90909090-9090-4090-8090-909090909090"
	sessions, service := &auditExportSessionStub{}, &auditExportServiceStub{}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	send := func(id, requestOrigin, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/api/v1/audit-events/emergency/"+id+"/acknowledge", strings.NewReader(body))
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Origin", requestOrigin)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	for _, response := range []*httptest.ResponseRecorder{
		send("invalid", origin, ""),
		send(eventID, "https://elsewhere.example.test", ""),
		send(eventID, origin, "{}"),
	} {
		if response.Code != http.StatusBadRequest || service.emergencyEvent != "" {
			t.Fatalf("invalid acknowledgement = %d, event %q", response.Code, service.emergencyEvent)
		}
	}
	response := send(eventID, origin, "")
	if response.Code != http.StatusNoContent || response.Header().Get("Cache-Control") != "no-store" || service.emergencyEvent != eventID || sessions.capability != authz.AuditRead {
		t.Fatalf("acknowledgement = %d, event %q, capability %q", response.Code, service.emergencyEvent, sessions.capability)
	}
	service.emergencyErr = auth.ErrOwnerSessionForbidden
	if response = send(eventID, origin, ""); response.Code != http.StatusForbidden {
		t.Fatalf("non-Owner acknowledgement = %d", response.Code)
	}
}
func TestAuditTimelineUsesAuditCapabilityAndNeverReturnsData(t *testing.T) {
	t.Parallel()
	sessions, service := &auditExportSessionStub{}, &auditExportServiceStub{}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events/timeline?category=device&actor=7fa55824-4251-4bd9-99a8-e087c293e474&q=enrollment&eventNames=device.enrollment.approved&cursor=signed-token", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", "test-csrf-token")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie is intentionally browser-readable.
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || sessions.capability != authz.AuditRead || service.timelineQuery.Cursor != "signed-token" || len(service.timelineQuery.EventNames) != 1 || service.timelineQuery.EventNames[0] != "device.enrollment.approved" || service.timelineQuery.Category != "device" || service.timelineQuery.Search != "enrollment" || service.timelineQuery.ActorUserID != "7fa55824-4251-4bd9-99a8-e087c293e474" || strings.Contains(response.Body.String(), "data") {
		t.Fatalf("status=%d capability=%q query=%+v body=%s", response.Code, sessions.capability, service.timelineQuery, response.Body.String())
	}
}

func TestAuditTimelineBlankFilterURLHasNoForceQuery(t *testing.T) {
	t.Parallel()
	sessions, service := &auditExportSessionStub{}, &auditExportServiceStub{}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		path   string
		status int
	}{{"/api/v1/audit-events/timeline", http.StatusOK}, {"/api/v1/audit-events/timeline?", http.StatusBadRequest}} {
		request := httptest.NewRequest(http.MethodGet, test.path, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", "test-csrf-token")
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- intentional browser-readable CSRF double-submit cookie.
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != test.status {
			t.Errorf("%s: status %d, want %d", test.path, response.Code, test.status)
		}
	}
}

func TestAuditTimelineRejectsUnboundAndDuplicateInputs(t *testing.T) {
	t.Parallel()
	sessions, service := &auditExportSessionStub{}, &auditExportServiceStub{}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{"page=2", "anchorAt=2026-09-27T08%3A00%3A00Z", "q=one&q=two", "eventNames=user.authenticated,user.authenticated", "eventNames=not-a-stored-event", "actor=not-a-uuid",
		"eventId=", "eventId=not-a-uuid", "eventId=00000000-0000-0000-0000-000000000000",
		"eventId=5a33abf4-14a7-4e75-ad4e-c0e562a5753d&eventId=5a33abf4-14a7-4e75-ad4e-c0e562a5753d",
		"eventId=5a33abf4-14a7-4e75-ad4e-c0e562a5753d&cursor=signed-token",
		"eventId=5a33abf4-14a7-4e75-ad4e-c0e562a5753d&eventNames=",
		"from=2026-09-27", "until=", "device=not-a-uuid", "from=2026-09-28T00:00:00Z&until=2026-09-27T00:00:00Z",
	} {
		service.timelineQuery = auditexport.TimelineQuery{Category: "not-called"}
		request := httptest.NewRequest(http.MethodGet, "/api/v1/audit-events/timeline?"+suffix, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("X-CSRF-Token", "test-csrf-token")
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: "test-csrf-token", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- intentional browser-readable CSRF double-submit cookie.
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest || service.timelineQuery.Category != "not-called" {
			t.Errorf("%s: status %d, service query %+v; want 400 without invocation", suffix, response.Code, service.timelineQuery)
		}
	}
}

func TestAuditExportRouteRequiresCapabilityAndReturnsDisclosedArtifact(t *testing.T) {
	t.Parallel()
	sessions, service := &auditExportSessionStub{}, &auditExportServiceStub{}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/audit-events/export", strings.NewReader(`{"format":"json","scope":{"eventTypes":[]}}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", "https://console.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusCreated || sessions.capability != authz.AuditExport || service.actor != "7fa55824-4251-4bd9-99a8-e087c293e474" {
		t.Fatalf("response=%d capability=%q actor=%q body=%s", response.Code, sessions.capability, service.actor, response.Body.String())
	}
	if response.Header().Get("X-BrewMDM-Audit-Truncated") != "true" || response.Header().Get("X-BrewMDM-Audit-Evidence-Digest") == "" || !strings.Contains(response.Body.String(), `"truncated":true`) {
		t.Fatalf("artifact disclosure headers=%v body=%s", response.Header(), response.Body.String())
	}
}

func TestAuditExportHistoryCatalogueAndRedownloadUseClosedRoutes(t *testing.T) {
	t.Parallel()
	sessions := &auditExportSessionStub{}
	service := &auditExportServiceStub{items: []auditexport.HistoryItem{{ID: "5a33abf4-14a7-4e75-ad4e-c0e562a5753d", RequesterUserID: "7fa55824-4251-4bd9-99a8-e087c293e474", Format: auditexport.JSON, State: auditexport.Available}}}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	for path, required := range map[string]string{
		"/api/v1/audit-events/exports":                                      `"requestedByUserId":"7fa55824-4251-4bd9-99a8-e087c293e474"`,
		"/api/v1/audit-events/export-event-types":                           `"endpoint.enrolled"`,
		"/api/v1/audit-events/exports/5a33abf4-14a7-4e75-ad4e-c0e562a5753d": `{}`,
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		result := response.Result()
		_ = result.Body.Close()
		if result.StatusCode != http.StatusOK || result.Header.Get("Content-Type") != "application/json" || !strings.Contains(response.Body.String(), required) {
			t.Fatalf("GET %s status=%d headers=%v body=%s", path, result.StatusCode, result.Header, response.Body.String())
		}
		if got := result.Header.Values("Cache-Control"); len(got) != 1 || got[0] != "no-store" {
			t.Errorf("GET %s: Cache-Control = %q, want [\"no-store\"]", path, got)
		}
	}
	if service.openActor != "7fa55824-4251-4bd9-99a8-e087c293e474" {
		t.Fatalf("redownload actor = %q", service.openActor)
	}
}

func TestAuditExportOpenAPIDocumentsDurableReads(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addAuditExportOpenAPI(document, &AuditExportRoutesConfig{}, false)
	paths := document["paths"].(map[string]any)
	for _, path := range []string{"/api/v1/audit-events/export", "/api/v1/audit-events/exports", "/api/v1/audit-events/exports/{artifactID}", "/api/v1/audit-events/export-event-types"} {
		if paths[path] == nil {
			t.Fatalf("OpenAPI omits %s", path)
		}
	}
}
