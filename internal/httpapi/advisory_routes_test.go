package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

type advisoryReadStub struct {
	overview advisory.Overview
	packages advisory.PackageFindingPage
	changes  advisory.FindingTransitionPage
	trend    advisory.FindingTrend
}

func (stub advisoryReadStub) Overview(context.Context, auth.Session) (advisory.Overview, error) {
	return stub.overview, nil
}

func (stub advisoryReadStub) PackageFindings(context.Context, auth.Session) (advisory.PackageFindingPage, error) {
	return stub.packages, nil
}

func (stub advisoryReadStub) FindingTransitions(context.Context, auth.Session, advisory.FindingTransitionQuery) (advisory.FindingTransitionPage, error) {
	return stub.changes, nil
}

func (stub advisoryReadStub) OpenFindingTrend(context.Context, auth.Session) (advisory.FindingTrend, error) {
	return stub.trend, nil
}

func TestAdvisoryRoutesKeepAssessmentStatesDistinct(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	refreshed := time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC)
	overview := advisory.Overview{
		Refresh: &advisory.Refresh{Provider: "osv", ProviderState: advisory.ProviderAvailable, InventoryAsOf: refreshed, ProviderAsOf: refreshed, CompletedAt: refreshed},
		Coverage: advisory.Coverage{
			SeedCoverage:               advisory.SeedCoveragePartial,
			AssessedInstallations:      10,
			MappedInstallations:        7,
			UnmappedInstallations:      3,
			CatalogueVersion:           "test-v1",
			CatalogueApprovedFormulae:  5,
			CataloguePendingFormulae:   2,
			CatalogueAmbiguousFormulae: 1,
			CatalogueRejectedFormulae:  1,
			CatalogueStaleFormulae:     1,
		},
		States: advisory.AssessmentStates{Unmapped: 3, ProviderUnavailable: 2, ZeroFindings: 4, Findings: 1},
	}
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: advisoryReadStub{overview: overview}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response = %d headers=%v body=%s", response.Code, response.Header(), response.Body.String())
	}
	for _, state := range []string{"\"unmapped\":3", "\"providerUnavailable\":2", "\"zeroFindings\":4", "\"findings\":1"} {
		if !strings.Contains(response.Body.String(), state) {
			t.Fatalf("response does not preserve %s: %s", state, response.Body.String())
		}
	}
	for _, field := range []string{"\"catalogueVersion\":\"test-v1\"", "\"catalogueApprovedFormulae\":5", "\"cataloguePendingFormulae\":2", "\"catalogueAmbiguousFormulae\":1", "\"catalogueRejectedFormulae\":1", "\"catalogueStaleFormulae\":1"} {
		if !strings.Contains(response.Body.String(), field) {
			t.Fatalf("response does not expose %s: %s", field, response.Body.String())
		}
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities?state=findings", nil)
	addOwnerWaveTwoCredentials(request)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("query response = %d", response.Code)
	}
}

func TestAdvisoryRoutesExposeBoundedPackageFindingDepthSeparately(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	page := advisory.PackageFindingPage{Items: []advisory.PackageFinding{{Kind: "formula", Identity: "homebrew/core/curl", AdvisoryID: "OSV-A", Severity: "HIGH", Source: "osv.dev", AffectedDevices: 2, PackageAdvisories: 1, PackageAffectedDevices: 2}}}
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: advisoryReadStub{packages: page}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities/packages", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"identity":"homebrew/core/curl"`) || !strings.Contains(response.Body.String(), `"affectedDevices":2`) {
		t.Fatalf("package response = %d %s", response.Code, response.Body.String())
	}
}

func TestAdvisoryRoutesExposeClosedFindingTransitionQuery(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	page := advisory.FindingTransitionPage{Items: []advisory.FindingTransition{{Kind: "cask", Identity: "homebrew/cask/firefox", AdvisoryID: "CVE-2026-0001", Transition: "resolved", ResolutionReason: stringPointer("uninstalled"), InstalledVersions: []string{"130.0"}, OccurredAt: time.Date(2026, time.August, 11, 12, 0, 0, 0, time.UTC), AffectedDevices: 2}}}
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: advisoryReadStub{changes: page}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities/changes?state=resolved&q=curl", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"kind":"cask"`) || !strings.Contains(response.Body.String(), `"resolutionReason":"uninstalled"`) || !strings.Contains(response.Body.String(), `"affectedDevices":2`) {
		t.Fatalf("changes response = %d %s", response.Code, response.Body.String())
	}
	for _, target := range []string{"/api/v1/vulnerabilities/changes?state=open", "/api/v1/vulnerabilities/changes?state=resolved&extra=true", "/api/v1/vulnerabilities/changes?state=resolved&state=detected", "/api/v1/vulnerabilities/changes?state=resolved&q=" + strings.Repeat("x", 201)} {
		request = httptest.NewRequest(http.MethodGet, target, nil)
		addOwnerWaveTwoCredentials(request)
		response = httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusBadRequest {
			t.Fatalf("%s response = %d", target, response.Code)
		}
	}
}

func TestAdvisoryRoutesExposeOpenFindingTrend(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	trend := advisory.FindingTrend{Items: []advisory.FindingTrendPoint{{OccurredAt: time.Date(2026, time.August, 12, 12, 0, 0, 0, time.UTC), OpenFindings: 4, Completeness: "partial"}}}
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: advisoryReadStub{trend: trend}, ExpectedOrigin: "https://control.example.test", ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/vulnerabilities/trend", nil)
	addOwnerWaveTwoCredentials(request)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"openFindings":4`) || !strings.Contains(response.Body.String(), `"completeness":"partial"`) {
		t.Fatalf("trend response = %d %s", response.Code, response.Body.String())
	}
}

type riskAcceptorFunc func(context.Context, auth.Session, advisory.RiskAcceptance) (string, error)

func (accept riskAcceptorFunc) AcceptRisk(ctx context.Context, session auth.Session, input advisory.RiskAcceptance) (string, error) {
	return accept(ctx, session, input)
}

func TestAdvisoryRiskRouteRejectsScopeWideningAndRequiresCSRF(t *testing.T) {
	t.Parallel()
	const origin = "https://control.example.test"
	const id = "123e4567-e89b-42d3-a456-426614174022"
	session := auth.Session{ID: "123e4567-e89b-42d3-a456-426614174020", UserID: "123e4567-e89b-42d3-a456-426614174021", Scope: auth.GeneralSession}
	router := chi.NewRouter()
	calls := 0
	accept := riskAcceptorFunc(func(_ context.Context, got auth.Session, input advisory.RiskAcceptance) (string, error) {
		calls++
		if got.ID != session.ID || input.PackageIdentity != "homebrew/core/curl" || input.PackageKind != "formula" || input.GroupID != id {
			t.Fatalf("route forwarded actor or scope incorrectly: %#v %#v", got, input)
		}
		return id, nil
	})
	if err := MountAdvisoryRoutes(router, AdvisoryRoutesConfig{Sessions: ownerWaveTwoSessionsStub{session: session}, Reads: advisoryReadStub{}, Risk: accept, ExpectedOrigin: origin, ResponseBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	const fields = `{"advisoryId":"CVE-2099-12345","reason":"Fixture reason","expiresAt":"2099-01-01T00:00:00Z","packageKind":"formula"`
	for _, tc := range []struct {
		body string
		csrf bool
		want int
	}{
		{fields + `}`, true, http.StatusBadRequest},
		{fields + `,"packageIdentity":"homebrew/core/curl","groupId":""}`, true, http.StatusBadRequest},
		{fields + `,"packageIdentity":"homebrew/core/curl","groupId":"` + id + `"}`, false, http.StatusUnauthorized},
		{fields + `,"packageIdentity":"homebrew/core/curl","groupId":"` + id + `"}`, true, http.StatusCreated},
	} {
		request := httptest.NewRequest(http.MethodPost, advisoryRiskPath, strings.NewReader(tc.body))
		addOwnerWaveTwoCredentials(request)
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		if !tc.csrf {
			request.Header.Del("X-CSRF-Token")
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != tc.want || tc.want == http.StatusCreated && !strings.Contains(response.Body.String(), id) {
			t.Fatalf("route = %d %s, want %d", response.Code, response.Body.String(), tc.want)
		}
	}
	if calls != 1 {
		t.Fatalf("mutation called %d times, want once", calls)
	}
}

func stringPointer(value string) *string { return &value }

func TestAdvisoryOpenAPIKeepsCoverageAndAssessmentStatesClosed(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addAdvisoryOpenAPI(document)
	paths := document["paths"].(map[string]any)
	if _, ok := paths["/api/v1/vulnerabilities"].(map[string]any)["get"]; !ok {
		t.Fatal("advisory OpenAPI route is absent")
	}
	if _, ok := paths["/api/v1/vulnerabilities/packages"].(map[string]any)["get"]; !ok {
		t.Fatal("advisory package OpenAPI route is absent")
	}
	if _, ok := paths["/api/v1/vulnerabilities/changes"].(map[string]any)["get"]; !ok {
		t.Fatal("advisory changes OpenAPI route is absent")
	}
	if _, ok := paths["/api/v1/vulnerabilities/trend"].(map[string]any)["get"]; !ok {
		t.Fatal("advisory trend OpenAPI route is absent")
	}
	_, schemas := openAPIComponents(document)
	for _, name := range []string{"AdvisoryRefreshV1", "AdvisoryCoverageV1", "AdvisoryAssessmentStatesV1", "AdvisoryFindingSummaryV1", "AdvisoryOverviewV1", "AdvisoryAssessmentProviderHealthV1", "AdvisoryPackageFindingV1", "AdvisoryPackageFindingPageV1", "AdvisoryFindingTransitionV1", "AdvisoryFindingTransitionPageV1"} {
		schema, ok := schemas[name].(map[string]any)
		if !ok || schema["additionalProperties"] != false {
			t.Fatalf("%s is missing or not closed: %#v", name, schema)
		}
	}
	overview := schemas["AdvisoryOverviewV1"].(map[string]any)
	providers := overview["properties"].(map[string]any)["providers"]
	if !reflect.DeepEqual(providers, map[string]any{"type": "array", "items": map[string]any{"$ref": "#/components/schemas/AdvisoryAssessmentProviderHealthV1"}}) {
		t.Fatalf("assessment provider schema = %#v", providers)
	}
	provider := schemas["AdvisoryAssessmentProviderHealthV1"].(map[string]any)
	if got := provider["required"].([]string); !reflect.DeepEqual(got, []string{"provider", "status", "lastAttemptAt", "lastSuccessAt", "advisoriesSeen", "consecutiveFailures", "versionsWaiting", "versionsStale", "remedyPath"}) {
		t.Fatalf("assessment provider fields = %#v", got)
	}
	states := schemas["AdvisoryAssessmentStatesV1"].(map[string]any)
	want := []string{"unmapped", "providerUnavailable", "zeroFindings", "findings", "disabled"}
	if got := states["required"].([]string); !reflect.DeepEqual(got, want) {
		t.Fatalf("assessment states = %#v, want %#v", got, want)
	}
	transition := schemas["AdvisoryFindingTransitionV1"].(map[string]any)
	if got := transition["required"].([]string); !reflect.DeepEqual(got, []string{"kind", "identity", "advisoryId", "transition", "resolutionReason", "installedVersions", "occurredAt", "affectedDevices"}) {
		t.Fatalf("transition fields = %#v", got)
	}
	coverage := schemas["AdvisoryCoverageV1"].(map[string]any)
	wantCoverage := []string{"seedCoverage", "assessedInstallations", "mappedInstallations", "unmappedInstallations", "catalogueVersion", "catalogueApprovedFormulae", "cataloguePendingFormulae", "catalogueAmbiguousFormulae", "catalogueRejectedFormulae", "catalogueStaleFormulae"}
	if got := coverage["required"].([]string); !reflect.DeepEqual(got, wantCoverage) {
		t.Fatalf("coverage fields = %#v, want %#v", got, wantCoverage)
	}
}
