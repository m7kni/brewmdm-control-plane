package httpapi

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeviceViewPreferencesMounted(t *testing.T) {
	t.Parallel()
	const path = "/api/v1/settings/device-views"
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	mint := func(role authz.Role) auth.OIDCGeneralSessionV1 {
		t.Helper()
		user := uuid.New()
		if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, user, string(role)); err != nil {
			t.Fatalf("seed preferences user: %v", err)
		}
		// All three people sign in through the same active provider.
		identity := testdb.EnsureIdentity(ctx, t, pool, user)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatalf("begin preferences session mint: %v", err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
		if err != nil {
			t.Fatalf("mint preferences session: %v", err)
		}
		t.Cleanup(func() {
			clear(minted.Credentials.SessionToken)
			clear(minted.Credentials.CSRFToken)
		})
		if err := tx.Commit(ctx); err != nil {
			t.Fatalf("commit preferences session: %v", err)
		}
		return minted
	}
	makeRouter := func() *readScopeFixture {
		t.Helper()
		sessions := auth.NewStore(pool)
		// Reuse the startup-bound sign-in configuration required by the serving
		// router. The preferences requests use already-issued OIDC sessions.
		oidcConfig := *oidcOnlyManifestConfig(t).OIDC
		oidcConfig.Sessions = sessions
		oidcConfig.ExpectedOrigin = readScopeOrigin
		router, err := NewRouter(RouterConfig{
			ReleaseVersion: "preferences-test", Ready: fleetHTTPReady{}, OIDCSessionAuthority: true,
			OIDC: &oidcConfig, BrowserSessions: sessions,
			RuntimeSettings: &RuntimeSettingsRoutesConfig{
				Sessions: sessions, Service: runtimesettings.NewStore(pool, runtimesettings.Shipped),
				ExpectedOrigin: readScopeOrigin, Features: func(context.Context) []runtimesettings.FeatureStatus { return nil },
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return &readScopeFixture{router: router}
	}
	publisher := mint(authz.Admin)
	admin, adminCreds := publisher.Session, publisher.Credentials
	colleagueCreds := mint(authz.Admin).Credentials
	operatorCreds := mint(authz.Operator).Credentials
	fixture := makeRouter()
	call := func(creds auth.SessionCredentials, method, body string, status int) string {
		t.Helper()
		fixture.creds = creds
		var data []byte
		if body != "" {
			data = []byte(body)
		}
		request := fixture.browserRequest(method, path, data)
		response := fixture.serve(request)
		if response.Code != status || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s %s = %d cache=%q: %s", method, path, response.Code, response.Header().Get("Cache-Control"), response.Body)
		}
		return response.Body.String()
	}
	initial := call(adminCreds, http.MethodGet, "", http.StatusOK)
	if !strings.Contains(initial, `"revision":0`) || !strings.Contains(initial, `"canShare":true`) {
		t.Fatalf("empty settings = %s", initial)
	}
	const value = `{"expectedRevision":0,"columns":"name,model","views":[{"name":"Unshared fixture","query":"search=private-marker","shared":false},{"name":"Shared fixture","query":"platform=macos&columns=name%2Cmodel","shared":true}]}`
	call(adminCreds, http.MethodPut, value, http.StatusOK)
	call(adminCreds, http.MethodPut, value, http.StatusConflict)
	call(adminCreds, http.MethodPut, strings.Replace(value, `"expectedRevision":0`, `"expectedRevision":1,"userId":"`+admin.UserID+`"`, 1), http.StatusBadRequest)
	call(adminCreds, http.MethodPut, strings.Replace(strings.Replace(value, `"expectedRevision":0`, `"expectedRevision":1`, 1), "platform=macos", "capabilities=fleet.read", 1), http.StatusBadRequest)
	call(operatorCreds, http.MethodPut, value, http.StatusForbidden)
	withoutCookie := fixture.browserRequest(http.MethodGet, path, nil)
	withoutCookie.Header.Del("Cookie")
	anonymous := fixture.serve(withoutCookie)
	if anonymous.Code != http.StatusUnauthorized || strings.Contains(anonymous.Body.String(), "fixture") {
		t.Fatalf("anonymous: %d %s", anonymous.Code, anonymous.Body)
	}

	// A newly composed router must recover the saved settings from the database.
	fixture = makeRouter()
	mine := call(adminCreds, http.MethodGet, "", http.StatusOK)
	if !strings.Contains(mine, `"revision":1`) || !strings.Contains(mine, `"columns":"name,model"`) || !strings.Contains(mine, "private-marker") {
		t.Fatalf("personal settings = %s", mine)
	}
	var colleague struct {
		Revision int               `json:"revision"`
		Columns  *string           `json:"columns"`
		Views    []json.RawMessage `json:"views"`
		Shared   []struct {
			Name  string `json:"name"`
			Query string `json:"query"`
		} `json:"sharedViews"`
	}
	shared := call(colleagueCreds, http.MethodGet, "", http.StatusOK)
	if err := json.Unmarshal([]byte(shared), &colleague); err != nil || colleague.Revision != 0 || colleague.Columns != nil || len(colleague.Views) != 0 || len(colleague.Shared) != 1 || colleague.Shared[0].Name != "Shared fixture" || colleague.Shared[0].Query != "platform=macos&columns=name%2Cmodel" || strings.Contains(shared, "private-marker") || strings.Contains(shared, admin.UserID) {
		t.Fatalf("colleague projection = %s (%v)", shared, err)
	}
	// View names belong to the user, not to a shared namespace. Saving the same
	// name as a publication does not edit the publisher's row or its audience.
	call(colleagueCreds, http.MethodPut, `{"expectedRevision":0,"columns":"name,platform","views":[{"name":"Shared fixture","query":"platform=ipados","shared":false}]}`, http.StatusOK)
	if body := call(adminCreds, http.MethodGet, "", http.StatusOK); body != mine {
		t.Fatalf("colleague save changed publisher settings: %s", body)
	}
	ownAndShared := call(colleagueCreds, http.MethodGet, "", http.StatusOK)
	var afterSave struct {
		Columns *string `json:"columns"`
		Views   []struct {
			Name   string `json:"name"`
			Query  string `json:"query"`
			Shared bool   `json:"shared"`
		} `json:"views"`
		SharedViews []struct {
			Query string `json:"query"`
		} `json:"sharedViews"`
	}
	if err := json.Unmarshal([]byte(ownAndShared), &afterSave); err != nil || afterSave.Columns == nil || *afterSave.Columns != "name,platform" || len(afterSave.Views) != 1 || afterSave.Views[0].Name != "Shared fixture" || afterSave.Views[0].Query != "platform=ipados" || afterSave.Views[0].Shared || len(afterSave.SharedViews) != 1 || afterSave.SharedViews[0].Query != "platform=macos&columns=name%2Cmodel" {
		t.Fatalf("colleague's own view and published view must coexist: %s (%v)", ownAndShared, err)
	}
	operator := call(operatorCreds, http.MethodGet, "", http.StatusOK)
	if !strings.Contains(operator, `"sharedViews":[]`) || !strings.Contains(operator, `"canShare":false`) || strings.Contains(operator, "fixture") {
		t.Fatalf("operator projection = %s", operator)
	}
	call(operatorCreds, http.MethodPut, `{"expectedRevision":0,"columns":"name","views":[{"name":"Operator view","query":"platform=ipados","shared":false}]}`, http.StatusOK)
	if body := call(adminCreds, http.MethodGet, "", http.StatusOK); strings.Contains(body, "Operator view") {
		t.Fatalf("operator private view leaked: %s", body)
	}
	// The fleet test pins this request to the browser's deviceViewQuery output.
	request, err := os.ReadFile("testdata/device-view-filters.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{"group=aaaaaaaa", "group=AAAAAAAA"},
		{"group=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "group=invalid"},
		{"supervised=false", "supervised=yes"},
		{"enrolmentType=user-enrollment-device", "enrolmentType=unknown"},
		{"warrantyEndsWithinDays=0", "warrantyEndsWithinDays=-1"},
		{"leaseEndsWithinDays=30", "leaseEndsWithinDays=030"},
		{"osVersion=26.1", "osVersion="},
		{"user=Lab+user", "user=%FF"},
		{"tag=pilot", "tag="},
	} {
		call(operatorCreds, http.MethodPut, strings.Replace(string(request), pair[0], pair[1], 1), http.StatusBadRequest)
	}
	call(operatorCreds, http.MethodPut, string(request), http.StatusOK)
	var want, got runtimesettings.DeviceViewPreferences
	if err := json.Unmarshal(request, &want); err != nil {
		t.Fatal(err)
	}
	saved := call(operatorCreds, http.MethodGet, "", http.StatusOK)
	if err := json.Unmarshal([]byte(saved), &got); err != nil || got.Revision != 2 || len(got.Views) != 1 || got.Views[0] != want.Views[0] {
		t.Fatalf("filtered view did not round-trip: %s (%v)", saved, err)
	}
	openAPI := fixture.serve(httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if openAPI.Code != http.StatusOK || !strings.Contains(openAPI.Body.String(), `"`+path+`"`) {
		t.Fatalf("preferences path missing from served OpenAPI: %d", openAPI.Code)
	}
	call(adminCreds, http.MethodPut, `{"expectedRevision":1,"columns":null,"views":[]}`, http.StatusOK)
	if body := call(colleagueCreds, http.MethodGet, "", http.StatusOK); !strings.Contains(body, `"sharedViews":[]`) {
		t.Fatalf("removed share remains visible: %s", body)
	}
}
