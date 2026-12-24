package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

type systemNodesReaderStub struct {
	view    nodes.View
	err     error
	calls   int
	session auth.Session
}

func (stub *systemNodesReaderStub) Read(_ context.Context, session auth.Session) (nodes.View, error) {
	stub.calls++
	stub.session = session
	return stub.view, stub.err
}

const systemNodesTestSession, systemNodesTestUser = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"

func systemNodesTestRouter(t *testing.T, reader *systemNodesReaderStub) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{ID: systemNodesTestSession, UserID: systemNodesTestUser, Scope: auth.GeneralSession}, nil
	})
	if err := MountSystemNodesRoutes(router, &SystemNodesRoutesConfig{Sessions: sessions, Reader: reader, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return router
}

func systemNodesRead(router http.Handler, target string, signedIn bool) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, target, nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if signedIn {
		addOnboardingBrowserCredentials(request)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestSystemNodesRouteReturnsTheRegistryToASignedInReader(t *testing.T) {
	t.Parallel()
	holder := "33333333-3333-4333-8333-333333333333"
	expires := time.Date(2026, 12, 21, 10, 0, 30, 0, time.UTC)
	reader := &systemNodesReaderStub{view: nodes.View{
		CommittedSchemaDigest: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		MaintenanceLease:      nodes.LeaseView{HolderNodeID: &holder, ExpiresAt: &expires},
		Nodes: []nodes.NodeView{{
			NodeID: holder, HostLabel: "node-a", ReleaseVersion: "1.2.3", State: "serving", Live: true,
			StartedAt: time.Date(2026, 12, 21, 9, 0, 0, 0, time.UTC), LastSeenAt: time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC),
			SchemaCurrent: true, ConfigurationMatches: true, HoldsMaintenanceLease: true,
		}},
		Warnings: []string{nodes.WarningMixedRelease},
	}}
	response := systemNodesRead(systemNodesTestRouter(t, reader), systemNodesPath, true)
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, Cache-Control = %q, body = %s", response.Code, response.Header().Get("Cache-Control"), response.Body.String())
	}
	if reader.calls != 1 || reader.session.ID != systemNodesTestSession || reader.session.UserID != systemNodesTestUser {
		t.Fatalf("reader calls = %d with session %#v, want one read as the signed-in session", reader.calls, reader.session)
	}
	const want = `{"committedSchemaDigest":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",` +
		`"maintenanceLease":{"holderNodeId":"33333333-3333-4333-8333-333333333333","expiresAt":"2026-12-21T10:00:30Z"},` +
		`"nodes":[{"nodeId":"33333333-3333-4333-8333-333333333333","hostLabel":"node-a","releaseVersion":"1.2.3","state":"serving","live":true,` +
		`"startedAt":"2026-12-21T09:00:00Z","lastSeenAt":"2026-12-21T10:00:00Z","schemaCurrent":true,"configurationMatches":true,"holdsMaintenanceLease":true}],` +
		`"warnings":["mixed-release"]}`
	var got, expected any
	if err := json.Unmarshal(response.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if err := json.Unmarshal([]byte(want), &expected); err != nil {
		t.Fatal(err)
	}
	gotJSON, _ := json.Marshal(got)
	expectedJSON, _ := json.Marshal(expected)
	if string(gotJSON) != string(expectedJSON) {
		t.Fatalf("body = %s\nwant   %s", gotJSON, expectedJSON)
	}
}

func TestSystemNodesRouteReturnsEmptyListsAndAFreeLeaseForAnEmptyRegistry(t *testing.T) {
	t.Parallel()
	response := systemNodesRead(systemNodesTestRouter(t, &systemNodesReaderStub{}), systemNodesPath, true)
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var body struct {
		MaintenanceLease map[string]any `json:"maintenanceLease"`
		Nodes            []any          `json:"nodes"`
		Warnings         []any          `json:"warnings"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	holder, hasHolder := body.MaintenanceLease["holderNodeId"]
	expiry, hasExpiry := body.MaintenanceLease["expiresAt"]
	if body.Nodes == nil || body.Warnings == nil || !hasHolder || holder != nil || !hasExpiry || expiry != nil {
		t.Fatalf("body = %s, want empty arrays and an explicit null lease", response.Body.String())
	}
}

func TestSystemNodesRouteRefusesBeforeAndAfterTheRead(t *testing.T) {
	t.Parallel()
	for name, testCase := range map[string]struct {
		target   string
		signedIn bool
		err      error
		status   int
		calls    int
	}{
		"no session":            {systemNodesPath, false, nil, http.StatusUnauthorized, 0},
		"query string":          {systemNodesPath + "?limit=1", true, nil, http.StatusBadRequest, 0},
		"without the authority": {systemNodesPath, true, nodes.ErrForbidden, http.StatusForbidden, 1},
		"registry unavailable":  {systemNodesPath, true, nodes.ErrUnavailable, http.StatusServiceUnavailable, 1},
	} {
		reader := &systemNodesReaderStub{err: testCase.err}
		response := systemNodesRead(systemNodesTestRouter(t, reader), testCase.target, testCase.signedIn)
		if response.Code != testCase.status || reader.calls != testCase.calls {
			t.Errorf("%s: status = %d, reads = %d; want %d and %d reads; body = %s", name, response.Code, reader.calls, testCase.status, testCase.calls, response.Body.String())
		}
		if got := response.Body.String(); got == "" || strings.Contains(got, "nodeId") || strings.Contains(got, "committedSchemaDigest") {
			t.Errorf("%s: refusal body = %s", name, got)
		}
	}
}

func TestSystemNodesRouteIsMountedOnlyWithItsDependencies(t *testing.T) {
	t.Parallel()
	router := chi.NewRouter()
	if err := MountSystemNodesRoutes(router, nil); err != nil {
		t.Fatalf("MountSystemNodesRoutes(nil) = %v", err)
	}
	if response := systemNodesRead(router, systemNodesPath, true); response.Code != http.StatusNotFound {
		t.Fatalf("unmounted route status = %d, want 404", response.Code)
	}
	sessions := ownerEnrollmentSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return auth.Session{}, nil
	})
	for name, config := range map[string]SystemNodesRoutesConfig{
		"no sessions": {Reader: &systemNodesReaderStub{}, ExpectedOrigin: ownerEnrollmentTestOrigin},
		"no reader":   {Sessions: sessions, ExpectedOrigin: ownerEnrollmentTestOrigin},
		"no origin":   {Sessions: sessions, Reader: &systemNodesReaderStub{}},
	} {
		if err := MountSystemNodesRoutes(chi.NewRouter(), &config); err == nil {
			t.Errorf("MountSystemNodesRoutes() accepted a configuration with %s", name)
		}
	}
}

func TestSystemNodesRouteNeedsGovernanceReadInTheAuthorityManifest(t *testing.T) {
	t.Parallel()
	authority, ok := routeAuthorityManifest["GET "+systemNodesPath]
	if !ok {
		t.Fatalf("the route authority manifest has no entry for GET %s", systemNodesPath)
	}
	if authority.kind != routeCapability || !slices.Equal(authority.capabilities, []authz.Capability{authz.GovernanceRead}) {
		t.Fatalf("authority = %#v, want the governance.read capability", authority)
	}
}

func TestSystemNodesOpenAPIDescribesAClosedViewWithoutStoredSecrets(t *testing.T) {
	t.Parallel()
	document := map[string]any{"paths": map[string]any{}}
	addSystemNodesOpenAPI(document, nil)
	if paths := document["paths"].(map[string]any); len(paths) != 0 {
		t.Fatalf("unmounted route paths = %#v", paths)
	}
	addSystemNodesOpenAPI(document, &SystemNodesRoutesConfig{})
	operation, ok := document["paths"].(map[string]any)[systemNodesPath].(map[string]any)["get"].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI omits GET %s", systemNodesPath)
	}
	for _, status := range []string{"200", "400", "401", "403", "503"} {
		if operation["responses"].(map[string]any)[status] == nil {
			t.Errorf("OpenAPI omits the %s response", status)
		}
	}
	schemas := document["components"].(map[string]any)["schemas"].(map[string]any)
	view, node := schemas["ControlPlaneNodesViewV1"].(map[string]any), schemas["ControlPlaneNodeV1"].(map[string]any)
	if view["additionalProperties"] != false || node["additionalProperties"] != false {
		t.Fatalf("the view and node schemas must be closed: %#v, %#v", view["additionalProperties"], node["additionalProperties"])
	}
	properties := node["properties"].(map[string]any)
	names := make([]string, 0, len(properties))
	for name := range properties {
		names = append(names, name)
	}
	slices.Sort(names)
	if want := []string{"configurationMatches", "holdsMaintenanceLease", "hostLabel", "lastSeenAt", "live", "nodeId", "releaseVersion", "schemaCurrent", "startedAt", "state"}; !slices.Equal(names, want) {
		t.Fatalf("node members = %v, want %v", names, want)
	}
	required := slices.Clone(node["required"].([]string))
	slices.Sort(required)
	if !slices.Equal(required, names) {
		t.Fatalf("required node members = %v, want every member", required)
	}
	warnings := view["properties"].(map[string]any)["warnings"].(map[string]any)["items"].(map[string]any)["enum"].([]string)
	if want := []string{"mixed-release", "configuration-differs", "no-lease-holder", "superseded-waiting", "sign-in-discovery-unavailable", "storage-not-verified", "package-store-full", "package-store-unwritable", "database-disk-full", "clock-step", "device-path-unavailable", "issuer-renewal-due", "tls-unobserved"}; !slices.Equal(warnings, want) {
		t.Fatalf("warning list = %v, want %v", warnings, want)
	}
}
