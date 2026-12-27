package httpapi

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

func (manifestReadScopeTokens) AdmitOperation(context.Context, string, apitoken.Scope, string) (auth.Session, apitoken.Actor, error) {
	panic("manifest placeholder is never called")
}

func TestSelectedActionRoutesInBothCompositions(t *testing.T) {
	want := map[string]string{
		"GET /api/v1/devices":                                                "fleet:read",
		"GET /api/v1/devices/{deviceId}":                                     "fleet:read",
		"GET /api/v1/mdm/enrolments":                                         "fleet:read",
		"GET /api/v1/mdm/enrolments/{enrolmentId}":                           "fleet:read",
		"GET /api/v1/devices/{deviceId}/effective-policy":                    "policy:read",
		"GET /api/v1/vulnerabilities":                                        "vulnerabilities:read",
		"GET /api/v1/vulnerabilities/packages":                               "vulnerabilities:read",
		"GET /api/v1/vulnerabilities/changes":                                "vulnerabilities:read",
		"GET /api/v1/vulnerabilities/trend":                                  "vulnerabilities:read",
		"GET /api/v1/scripts":                                                "scripts:read",
		"GET /api/v1/scripts/{scriptId}":                                     "scripts:read",
		"GET /api/v1/scripts/{scriptId}/runs":                                "scripts:read",
		"GET /api/v1/devices/{deviceId}/script-runs":                         "scripts:read",
		"POST /api/v1/scripts/{scriptId}/runs":                               "scripts:run",
		"GET /api/v1/mdm/package-catalogue":                                  "packages:read",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}":                   "packages:read",
		"GET /api/v1/mdm/package-catalogue/items/{itemId}/assignment-status": "packages:read",
		"POST /api/v1/mdm/package-catalogue/items/{itemId}/install":          "packages:install",
	}
	for _, config := range []RouterConfig{fullManifestRouterConfig(t), oidcOnlyManifestConfig(t)} {
		document := servedOpenAPI(t, composeFullManifestRouter(t, config))
		listed, ok := document["x-brewmdm-selected-action-operations"].(map[string]any)
		if !ok || len(listed) != len(want) {
			t.Fatalf("selected action index = %v, want %v", listed, want)
		}
		for route, action := range want {
			if listed[route] != action {
				t.Errorf("%s requires %v, want %s", route, listed[route], action)
			}
		}
		got := map[string]string{}
		for path, raw := range document["paths"].(map[string]any) {
			for method, value := range raw.(map[string]any) {
				op, _ := value.(map[string]any)
				if action, ok := op["x-brewmdm-required-token-action"].(string); ok {
					got[strings.ToUpper(method)+" "+path] = action
				}
			}
		}
		if !maps.Equal(got, want) {
			t.Errorf("OIDC-only=%t: selected routes = %v, want %v", config.OIDCSessionAuthority, got, want)
		}
	}
}

func (f *readScopeFixture) mintSelectedREST(scope apitoken.ActionScope, actions ...string) apitoken.Minted {
	f.t.Helper()
	minted, err := f.tokens.Mint(f.ctx, f.owner, apitoken.MintInput{Name: "automation", Actions: actions, Scope: &scope, ExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Second)})
	if err != nil {
		f.t.Fatal(err)
	}
	return minted
}

func TestSelectedActionReadAdmission(t *testing.T) {
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.RateLimit{Requests: 4, Window: time.Minute}, 50)
	scope := apitoken.ActionScope{Kind: "fleet"}
	vulnerabilities := f.mintSelectedREST(scope, "vulnerabilities:read")
	for _, path := range []string{"/api/v1/vulnerabilities", "/api/v1/vulnerabilities/packages", "/api/v1/vulnerabilities/trend", "/api/v1/vulnerabilities/changes?state=detected"} {
		response := f.get(path, vulnerabilities.Secret)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || !json.Valid(response.Body.Bytes()) {
			t.Fatalf("%s = %d, want no-store JSON", path, response.Code)
		}
	}
	if response := f.get("/api/v1/vulnerabilities", vulnerabilities.Secret); response.Code != http.StatusTooManyRequests || response.Header().Get("Retry-After") == "" {
		t.Fatalf("fifth read = %d, want 429 with Retry-After", response.Code)
	}
	policy := f.mintSelectedREST(scope, "policy:read")
	path := "/api/v1/devices/" + uuid.NewString() + "/effective-policy"
	if got := f.get(path, policy.Secret).Code; got != http.StatusNotFound {
		t.Fatalf("missing policy = %d, want 404 from explainer", got)
	}
	mixed := bearerRequest(http.MethodGet, path, policy.Secret)
	mixed.Header.Set("Origin", readScopeOrigin)
	if got := f.serve(mixed).Code; got != http.StatusBadRequest {
		t.Fatalf("mixed browser headers = %d", got)
	}
}

func TestSelectedActionEnrolmentMembership(t *testing.T) {
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 50)
	pool := f.h.ApplicationPool()
	inside := seedProfileScopeEnrolment(f.ctx, t, pool, "pilot")
	outside := seedProfileScopeEnrolment(f.ctx, t, pool, "other")
	group := seedProfileScopeGroup(f.ctx, t, pool, f.owner.UserID, "Pilot", 0, inside)
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, limits.PageItems)
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(pool)
	f.router, err = NewRouter(RouterConfig{ReleaseVersion: "selected-test", Ready: fleetHTTPReady{}, BrowserSessions: sessions, BrowserOrigin: readScopeOrigin, DeviceGroupScopes: sessions,
		APITokens:  &APITokenRoutesConfig{Sessions: sessions, Service: f.tokens, ExpectedOrigin: readScopeOrigin},
		MDMDevices: &MDMDeviceRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: readScopeOrigin, ResponseBytes: limits.ResponseBytes, Limits: limits}})
	if err != nil {
		t.Fatal(err)
	}
	token := f.mintSelectedREST(apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group.String()}}, "fleet:read")
	const path = "/api/v1/mdm/enrolments"
	var page deviceread.EnrolmentPage
	if got := f.get(path, token.Secret); got.Code != http.StatusOK || json.Unmarshal(got.Body.Bytes(), &page) != nil || len(page.Enrolments) != 1 || page.Enrolments[0].EnrolmentID != inside.String() || page.NextCursor != nil {
		t.Fatalf("filtered enrolments = %d, want the pilot only", got.Code)
	}
	for suffix, want := range map[string]int{inside.String(): http.StatusOK, outside.String(): http.StatusNotFound, inside.String() + "?view=eligibility": http.StatusForbidden, inside.String() + "/commands": http.StatusForbidden} {
		if got := f.get(path+"/"+suffix, token.Secret).Code; got != want {
			t.Errorf("enrolment read = %d, want %d", got, want)
		}
	}
	moveProfileScopeEnrolmentOutOfGroup(f.ctx, t, f.h, f.owner.UserID, group, inside)
	if got := f.get(path+"/"+inside.String(), token.Secret).Code; got != http.StatusNotFound {
		t.Fatalf("moved enrolment = %d, want 404", got)
	}
}

func TestSelectedActionDeviceMembership(t *testing.T) {
	f := newReadScopeFixture(t, authz.Owner, true, apitoken.DefaultRateLimit, 1)
	now := time.Now().Add(-time.Hour)
	first := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "first private name", now)
	second := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "second private name", now.Add(time.Minute))
	service := groups.NewService(f.h.ApplicationPool(), groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	created, err := service.Create(f.ctx, groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: "Pilot", EndpointIDs: []string{first}, IdempotencyDigest: digestOf("pilot"), RequestFingerprint: digestOf("pilot create")})
	if err != nil {
		t.Fatal(err)
	}
	group := created.Group.ID
	token := f.mintSelectedREST(apitoken.ActionScope{Kind: "groups", DeviceGroupIDs: []string{group}}, "fleet:read")
	check := func(want, hidden string) {
		t.Helper()
		response := f.get("/api/v1/devices", token.Secret)
		var page scopedDevicePage
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || page.NextCursor != nil || strings.Contains(response.Body.String(), "private name") {
			t.Fatalf("selected page: status %d, invalid or unmasked page", response.Code)
		}
		if want == "" {
			if len(page.Items) != 0 {
				t.Fatal("last group deletion must leave an empty page")
			}
		} else if len(page.Items) != 1 || page.Items[0].ID != want || f.get("/api/v1/devices/"+want, token.Secret).Code != http.StatusOK {
			t.Fatal("wrong visible device")
		}
		if got := f.get("/api/v1/devices/"+hidden, token.Secret); got.Code != http.StatusNotFound || strings.Contains(got.Body.String(), hidden) {
			t.Fatalf("hidden detail = %d, want opaque 404", got.Code)
		}
	}
	check(first, second)
	_, err = service.Revise(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: group, Name: "Pilot", EndpointIDs: []string{second}, IdempotencyDigest: digestOf("move"), RequestFingerprint: digestOf("pilot move")})
	if err != nil {
		t.Fatal(err)
	}
	check(second, first)
	if err := service.Delete(f.ctx, f.owner.UserID, f.owner.ID, group); err != nil {
		t.Fatal(err)
	}
	check("", second)
}

// At the two write service boundaries require the exact token use, never a
// browser or agent session. Business approval is checked in each service.
type selectedScriptSink struct {
	ManagedScriptService
	session auth.Session
}

func (s *selectedScriptSink) RunNow(_ context.Context, session auth.Session, _ string, _ []string, _ int64) ([]managedscript.RunRequest, error) {
	s.session = session
	return []managedscript.RunRequest{}, nil
}

type selectedPackageSink struct {
	MDMPackageCatalogueService
	session auth.Session
}

func (s *selectedPackageSink) InstallOnMac(_ context.Context, session auth.Session, _, _, _ uuid.UUID, _ string) (appinstall.Delivery, error) {
	s.session = session
	return appinstall.Delivery{}, nil
}

func TestSelectedActionWriteBoundary(t *testing.T) {
	f := newReadScopeFixture(t, authz.Admin, true, apitoken.DefaultRateLimit, 50)
	config := oidcOnlyManifestConfig(t)
	config.APITokens.Service = f.tokens
	catalogue, err := pkgcatalogue.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	scripts := &selectedScriptSink{ManagedScriptService: managedscript.NewService(f.h.ApplicationPool())}
	packages := &selectedPackageSink{MDMPackageCatalogueService: catalogue}
	config.ManagedScripts.Service = scripts
	config.ManagedScripts.RequestBytes = 4096
	config.MDMPackageCatalogue.Service = packages
	f.router = composeFullManifestRouter(t, config)
	scope := apitoken.ActionScope{Kind: "fleet"}
	token := f.mintSelectedREST(scope, "fleet:read", "scripts:read", "scripts:run", "packages:read", "packages:install")
	reads := f.mintSelectedREST(scope, "fleet:read", "scripts:read", "packages:read")
	item := "/api/v1/mdm/package-catalogue/items/" + uuid.NewString()
	script := "/api/v1/scripts/" + uuid.NewString()
	device := seedReadScopeDevice(f.ctx, t, f.h, f.owner.UserID, "Pilot", time.Now().Add(-time.Hour))
	// Existing lists and missing objects must reach the real readers, not
	// stop with an authority failure or fall back to browser sessions.
	for path, want := range map[string]int{
		"/api/v1/scripts": http.StatusOK,
		script:            http.StatusNotFound,
		script + "/runs":  http.StatusNotFound,
		"/api/v1/devices/" + device + "/script-runs": http.StatusOK,
		"/api/v1/mdm/package-catalogue":              http.StatusOK,
		item:                                         http.StatusNotFound,
		item + "/assignment-status":                  http.StatusNotFound,
	} {
		if got := f.get(path, reads.Secret).Code; got != want {
			t.Errorf("GET %s = %d, want %d", path, got, want)
		}
	}
	for _, tc := range []struct {
		path, body, action string
		status             int
		session            *auth.Session
	}{
		{script + "/runs", `{"deviceIds":["` + uuid.NewString() + `"]}`, "scripts:run", http.StatusCreated, &scripts.session},
		{item + "/install", `{"enrolmentId":"` + uuid.NewString() + `"}`, "packages:install", http.StatusAccepted, &packages.session},
	} {
		send := func(secret string) int {
			request := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+secret)
			if tc.action == "packages:install" {
				request.Header.Set("Idempotency-Key", uuid.NewString())
			}
			return f.serve(request).Code
		}
		if got := send(reads.Secret); got != http.StatusForbidden {
			t.Fatalf("read-only %s = %d", tc.action, got)
		}
		if got := send(token.Secret); got != tc.status {
			t.Fatalf("%s = %d, want %d", tc.action, got, tc.status)
		}
		s := tc.session
		if s.SelectedGrant == nil || s.SelectedGrant.Action != tc.action || s.SelectedGrant.UseID == uuid.Nil || s.SelectedGrant.TokenID.String() != token.Token.ID || s.UserID != f.owner.UserID || s.AgentGrant != nil || s.ReadGrant != nil || s.ID != "" || s.Scope != "" {
			t.Fatalf("wrong authority for %s", tc.action)
		}
	}
	for _, path := range []string{
		"/api/v1/operations", "/api/v1/access/api-tokens", "/api/v1/access/api-tokens/" + token.Token.ID + "/rotate",
		"/api/v1/scripts", script + "/revisions", item + "/uninstall", item + "/assignments", "/api/v1/device-enrollment/preauthorizations",
	} {
		if code := f.serve(bearerRequest(http.MethodPost, path, token.Secret)).Code; code != http.StatusForbidden {
			t.Errorf("POST %s = %d, want 403", path, code)
		}
	}
	for _, path := range []string{"/api/v1/access/api-tokens", "/api/v1/inventory/homebrew/package-rollups", item + "/assignments", "/api/v1/vulnerabilities"} {
		if code := f.get(path, token.Secret).Code; code != http.StatusForbidden {
			t.Errorf("GET %s = %d, want 403", path, code)
		}
	}
}
