package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

func TestAccessReleaseGainsAreAnOwnerOnlyProjection(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startSCIMRouteHarness(t)
	owner, member, _, identity := seedSCIMRouteIdentities(ctx, t, h)
	pool := h.ApplicationPool()
	adminID := uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role) SELECT id,false,'admin' FROM person`, adminID); err != nil {
		t.Fatal(err)
	}
	admin := seedSCIMRouteSession(ctx, t, h, adminID)
	directory, err := scim.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	actor := seedSCIMRouteActor(ctx, t, h)
	for _, choice := range []scim.GroupMappingChoice{{Role: scim.RoleOperator}, {Role: scim.RoleAuditor, Scope: scim.MappingScope{Limited: true, GroupIDs: []uuid.UUID{}}}} {
		group := string(choice.Role)
		preview, err := directory.PreviewGroupMapping(ctx, group, choice)
		if err != nil {
			t.Fatal(err)
		}
		if err := directory.SetGroupMapping(ctx, owner.session, group, choice, preview.Version); err != nil {
			t.Fatal(err)
		}
		if _, err := directory.ReplaceGroup(ctx, actor, scim.Group{ID: group, DisplayName: group, Members: []string{identity.String()}}); err != nil {
			t.Fatal(err)
		}
	}
	router := chi.NewRouter()
	if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{Service: access.NewService(pool, audit.NewPostgresAppender()), Sessions: auth.NewStore(pool), ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	call := func(method, path, body string, caller *scimRouteSessions) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if caller != nil {
			addBrowserSessionCredentials(req, caller.token[:], caller.csrf[:])
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	const gains = "/api/v1/access/release-gains"
	for _, tc := range []struct {
		caller     *scimRouteSessions
		path, body string
		status     int
	}{{nil, gains, "", 401}, {&admin, gains, "", 403}, {&owner, gains, "{}", 400}, {&owner, gains + "?apply=true", "", 400}} {
		if got := call(http.MethodGet, tc.path, tc.body, tc.caller); got.Code != tc.status || strings.Contains(got.Body.String(), member.String()) {
			t.Fatalf("gains refusal = %d, want %d with no person", got.Code, tc.status)
		}
	}
	for range 2 {
		got := call(http.MethodGet, gains, "", &owner)
		var view access.ReleaseGainsView
		if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(got.Body.Bytes(), &view) != nil || len(view.Releases) != 1 {
			t.Fatalf("release gains = %d %s", got.Code, got.Body)
		}
		release := view.Releases[0]
		if release.Release != "09" || release.RecordedAt != nil || len(release.Gains) != 1 || release.Gains[0].UserID != member.String() || len(release.Gains[0].Assignments) != 1 || release.Gains[0].Assignments[0].Role != "auditor" || !strings.Contains(got.Body.String(), `"deviceGroupIds":[]`) || !strings.Contains(got.Body.String(), `"recordedAt":null`) {
			t.Fatalf("wrong projection: %s", got.Body)
		}
	}
	var untouched bool
	if err := pool.QueryRow(ctx, `SELECT NOT EXISTS(SELECT FROM access_release_gains) AND (SELECT role FROM access_assignments WHERE user_id=$1)='operator'`, member).Scan(&untouched); err != nil || !untouched {
		t.Fatalf("projection changed live access: %v", err)
	}
	for _, retired := range []struct{ method, path string }{{"GET", "/api/v1/access/upgrade-plan"}, {"PUT", "/api/v1/access/upgrade-plan"}, {"POST", "/api/v1/access/upgrade-plan/replacements"}, {"PATCH", "/api/v1/access/users/" + member.String()}, {"PUT", "/api/v1/access/users/" + member.String() + "/device-group-scope"}} {
		if got := call(retired.method, retired.path, "", &owner); got.Code != http.StatusNotFound {
			t.Errorf("retired route %s %s = %d", retired.method, retired.path, got.Code)
		}
	}
}
