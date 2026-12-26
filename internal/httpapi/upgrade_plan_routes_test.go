package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestUpgradePlanEmptyScopeRoundTrip(t *testing.T) {
	t.Parallel()
	for _, scope := range []access.UpgradeScope{{Kind: access.UpgradeScopeGroups, DeviceGroupIDs: []string{}}, {Kind: access.UpgradeScopeFleet}} {
		w := httptest.NewRecorder()
		writeNoStoreJSON(w, http.StatusOK, scope)
		got, ok := decodeUpgradeScope(w.Body.Bytes())
		if !ok || got.Kind != scope.Kind || (got.DeviceGroupIDs == nil) != (scope.DeviceGroupIDs == nil) {
			t.Fatalf("upgrade scope cannot be submitted unchanged: %s", w.Body.String())
		}
	}
}

func TestUpgradePlanRoutesAuthorityStrictJSONAndConflict(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	origin := "https://control.example.test"

	makeSession := func(role string, fresh bool) (string, []byte, []byte) {
		t.Helper()
		userID, sessionID := uuid.NewString(), uuid.NewString()
		token := []byte(strings.ReplaceAll(userID, "-", ""))
		csrf := []byte(strings.ReplaceAll(sessionID, "-", ""))
		td := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token...))
		cd := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
		if _, err := pool.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1,$2,'active')`, userID, role); err != nil {
			t.Fatal(err)
		}
		freshExpr := "clock_timestamp()"
		if !fresh {
			freshExpr = "clock_timestamp() - interval '2 hours'"
		}
		if _, err := pool.Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, idle_expires_at, absolute_expires_at) VALUES ($1,$2,'general',$3,$4,`+freshExpr+`,clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, sessionID, userID, td[:], cd[:]); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(ctx, t, pool, sessionID)
		return userID, token, csrf
	}

	ownerID, ownerToken, ownerCSRF := makeSession("owner", true)
	_, staleOwnerToken, staleOwnerCSRF := makeSession("owner", false)
	adminID, adminToken, adminCSRF := makeSession("admin", true)
	limitedOpID, _, _ := makeSession("operator", true)
	unrestrictedOpID, _, _ := makeSession("operator", true)

	// Seed a device group, a limited Admin, a limited directory Operator and an
	// unrestricted directory Operator sharing the same mapping.
	groupID := uuid.NewString()
	if _, err := pool.Exec(ctx, `WITH new_group AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Lab Macs',1,$2,clock_timestamp(),clock_timestamp()) RETURNING *
	) INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
	SELECT id,current_revision,name,$3,created_by_user_id,created_at FROM new_group`, groupID, ownerID, make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{adminID, limitedOpID} {
		if _, err := pool.Exec(ctx, `INSERT INTO user_device_group_scopes(user_id,set_by_user_id,set_at) VALUES($1,$2,clock_timestamp())`, uid, ownerID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO user_device_group_scope_groups(user_id,group_id) VALUES($1,$2)`, uid, groupID); err != nil {
			t.Fatal(err)
		}
	}
	var connID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM oidc_connections WHERE state='active'`).Scan(&connID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scim_groups(connection_id,external_group_id,display_name,created_at,updated_at) VALUES($1,'shared-ops','Shared Operators',clock_timestamp(),clock_timestamp())`, connID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at) VALUES($1,'shared-ops','operator',$2,clock_timestamp(),clock_timestamp())`, connID, ownerID); err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ uid, ext, uname string }{
		{limitedOpID, "ext-lim-op", "lim-op@example.test"},
		{unrestrictedOpID, "ext-full-op", "full-op@example.test"},
	} {
		if _, err := pool.Exec(ctx, `UPDATE users SET role_source='scim' WHERE id=$1`, item.uid); err != nil {
			t.Fatal(err)
		}
		var oidcID uuid.UUID
		if err := pool.QueryRow(ctx, `SELECT id FROM oidc_identities WHERE user_id=$1 LIMIT 1`, item.uid).Scan(&oidcID); err != nil {
			t.Fatal(err)
		}
		scimID := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO scim_identities(id,connection_id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
			SELECT $1,$2,$3,$4,$5,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE id=$6`, scimID, connID, item.ext, item.uname, item.uid, oidcID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO scim_group_memberships(connection_id,external_group_id,scim_identity_id,created_at) VALUES($1,'shared-ops',$2,clock_timestamp())`, connID, scimID); err != nil {
			t.Fatal(err)
		}
	}

	router := chi.NewRouter()
	if err := MountAccessLifecycleRoutes(router, &AccessLifecycleRoutesConfig{
		Sessions:       auth.NewStore(pool),
		Service:        access.NewService(pool, audit.NewPostgresAppender()),
		ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}

	call := func(method, path, body string, token, csrf []byte) *httptest.ResponseRecorder {
		t.Helper()
		var reader *strings.Reader
		if body != "" {
			reader = strings.NewReader(body)
		} else {
			reader = strings.NewReader("")
		}
		req := httptest.NewRequest(method, path, reader)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("Sec-Fetch-Mode", "cors")
		if method != http.MethodGet {
			req.Header.Set("Origin", origin)
			req.Header.Set("Content-Type", "application/json")
		}
		if token != nil {
			req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
			req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrf), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie must remain browser-readable.
			req.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrf))
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Unauthenticated -> 401.
	if got := call(http.MethodGet, upgradePlanPath, "", nil, nil); got.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET = %d, want 401", got.Code)
	}
	// Non-Owner (Admin) -> 403 and leaks no user or group names.
	if got := call(http.MethodGet, upgradePlanPath, "", adminToken, adminCSRF); got.Code != http.StatusForbidden || strings.Contains(got.Body.String(), "shared-ops") {
		t.Fatalf("admin GET = %d %s, want 403 without plan details", got.Code, got.Body.String())
	}
	// Owner reads plan -> 200 with limited Admin and conflicting mapping.
	readResp := call(http.MethodGet, upgradePlanPath, "", ownerToken, ownerCSRF)
	if readResp.Code != http.StatusOK {
		t.Fatalf("owner GET = %d %s", readResp.Code, readResp.Body.String())
	}
	var view access.UpgradePlanView
	if err := json.Unmarshal(readResp.Body.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if len(view.LimitedPeople) != 2 || len(view.Mappings) != 1 || !view.Mappings[0].MustSplit {
		t.Fatalf("unexpected plan view: people=%d mappings=%+v", len(view.LimitedPeople), view.Mappings)
	}

	// Strict JSON checks -> 400 (unknown field, confirmed=false, fleet with deviceGroupIds).
	for _, bad := range []string{
		`{"expectedVersion":"` + view.Version + `","confirmed":false,"mappings":[]}`,
		`{"expectedVersion":"` + view.Version + `","confirmed":true,"mappings":[],"extra":1}`,
		`{"expectedVersion":"` + view.Version + `","confirmed":true,"mappings":[{"connectionId":"` + connID.String() + `","externalGroupId":"shared-ops","scope":{"kind":"fleet","deviceGroupIds":[]}}]}`,
	} {
		if got := call(http.MethodPut, upgradePlanPath, bad, ownerToken, ownerCSRF); got.Code != http.StatusBadRequest {
			t.Fatalf("bad PUT %s = %d, want 400", bad, got.Code)
		}
	}

	// Stale Owner session on PUT -> 403 step-up-required.
	validBody := `{"expectedVersion":"` + view.Version + `","confirmed":true,"mappings":[{"connectionId":"` + connID.String() + `","externalGroupId":"shared-ops","scope":{"kind":"groups","deviceGroupIds":["` + groupID + `"]}}]}`
	if got := call(http.MethodPut, upgradePlanPath, validBody, staleOwnerToken, staleOwnerCSRF); got.Code != http.StatusForbidden {
		t.Fatalf("stale-stepup PUT = %d %s, want 403", got.Code, got.Body.String())
	}

	// Unequal plan (with limited Admin + conflicting unrestricted member) -> 409 and leaves A unchanged.
	if got := call(http.MethodPut, upgradePlanPath, validBody, ownerToken, ownerCSRF); got.Code != http.StatusConflict {
		t.Fatalf("unequal PUT = %d %s, want 409", got.Code, got.Body.String())
	}
	var planCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM access_plan`).Scan(&planCount); err != nil || planCount != 0 {
		t.Fatalf("refused PUT wrote access_plan rows: count=%d err=%v", planCount, err)
	}

	// Replace local limited Admin via POST /replacements -> 200 and preserves group scope.
	repResp := call(http.MethodPost, upgradePlanReplacementsPath, `{"expectedVersion":"`+view.Version+`","userId":"`+adminID+`"}`, ownerToken, ownerCSRF)
	if repResp.Code != http.StatusOK {
		t.Fatalf("POST /replacements = %d %s, want 200", repResp.Code, repResp.Body.String())
	}
	var afterReplace access.UpgradePlanView
	if err := json.Unmarshal(repResp.Body.Bytes(), &afterReplace); err != nil {
		t.Fatal(err)
	}
	if afterReplace.Version == view.Version || afterReplace.LimitedAdministrator.ExistingRoleID == nil {
		t.Fatalf("expected updated version and Limited administrator role ID, got %+v", afterReplace)
	}
}
