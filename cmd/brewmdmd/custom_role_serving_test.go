package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/compliance"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

func TestServingOIDCCustomRoleLifecycle(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	pool := harness.ApplicationPool()
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL), func(routes *httpapi.RouterConfig) {
		appender := audit.NewPostgresAppender()
		routes.AccessLifecycle = &httpapi.AccessLifecycleRoutesConfig{
			Sessions: routes.BrowserSessions, Service: access.NewService(pool, appender), ExpectedOrigin: firstOwnerOrigin,
		}
		routes.OwnerWaveTwo = &httpapi.OwnerWaveTwoRoutesConfig{
			Sessions: routes.BrowserSessions, Reads: ownerread.NewService(pool, limits.PageItems, limits.ResponseBytes),
			Activation: policy.NewService(pool, nil, appender), Compliance: compliance.NewService(pool, appender),
			ExpectedOrigin: firstOwnerOrigin, CursorUTF8Bytes: limits.CursorUTF8Bytes, ResponseBytes: limits.ResponseBytes,
		}
	})
	assertStatus := func(w *httptest.ResponseRecorder, want int) {
		t.Helper()
		if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("HTTP status=%d, cache=%q; want %d, no-store: %s", w.Code, w.Header().Get("Cache-Control"), want, w.Body)
		}
	}
	decode := func(w *httptest.ResponseRecorder, value any) {
		t.Helper()
		if err := json.Unmarshal(w.Body.Bytes(), value); err != nil {
			t.Fatal(err)
		}
	}
	owner := console.signIn(oidcOnlySubject)
	var actor struct{ UserID string }
	if console.call(owner, http.MethodGet, "/api/v1/session", "", &actor) != http.StatusOK || uuid.Validate(actor.UserID) != nil {
		t.Fatal("could not establish synthetic Owner")
	}

	const path = "/api/v1/access/custom-roles"
	type definition struct {
		ID           string
		Revision     int64
		Name         string
		Capabilities []authz.Capability
	}
	list := func() []definition {
		t.Helper()
		response := console.browserRequest(owner, http.MethodGet, path, "")
		assertStatus(response, http.StatusOK)
		var view struct {
			Items     []definition
			Grantable []authz.Capability
		}
		decode(response, &view)
		if !slices.Contains(view.Grantable, authz.FleetRead) || slices.Contains(view.Grantable, authz.EndpointSecretsManage) || slices.Contains(view.Grantable, authz.AccessMutate) || view.Items == nil {
			t.Fatalf("catalogue grant ceiling or empty shape wrong: %v", view.Grantable)
		}
		return view.Items
	}
	if len(list()) != 0 {
		t.Fatal("synthetic instance already has custom roles")
	}
	assertStatus(console.browserRequest(consoleAccount{session: owner.session}, http.MethodGet, path, ""), http.StatusUnauthorized)
	const create = `{"name":"Fixture custom reader","capabilities":["fleet.read"]}`
	post := func(account consoleAccount, url, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		response := console.browserRequest(account, http.MethodPost, url, body)
		assertStatus(response, status)
		return response
	}
	var denial struct{ Error string }
	decode(post(owner, path, create, http.StatusForbidden), &denial)
	if denial.Error != "step-up-required" {
		t.Fatalf("unconfirmed Owner refusal = %q", denial.Error)
	}
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	for _, set := range []string{`["endpoint-secrets.manage"]`, `["access.mutate"]`, `["fleet.read","fleet.read"]`, `[]`} {
		post(owner, path, `{"name":"Fixture rejected","capabilities":`+set+`}`, http.StatusBadRequest)
	}
	post(owner, path, `{"name":"Owner","capabilities":["fleet.read"]}`, http.StatusBadRequest)
	var created definition
	decode(post(owner, path, create, http.StatusCreated), &created)
	if uuid.Validate(created.ID) != nil || created.Revision != 1 {
		t.Fatalf("bad committed version: %+v", created)
	}
	resource := path + "/" + created.ID
	post(owner, resource+"/revise", `{"name":"Fixture fleet reader","capabilities":["fleet.read"],"expectedRevision":1}`, http.StatusOK)
	if roles := list(); len(roles) != 1 || roles[0].ID != created.ID || roles[0].Name != "Fixture fleet reader" || roles[0].Revision != 2 || !slices.Equal(roles[0].Capabilities, []authz.Capability{authz.FleetRead}) {
		t.Fatalf("live catalogue = %+v", roles)
	}

	const subject = "fixture-assigned-role-holder"
	var assigned struct{ UserID, CustomRoleID string }
	decode(post(owner, "/api/v1/access/users", `{"subject":"`+subject+`","customRoleId":"`+created.ID+`"}`, http.StatusCreated), &assigned)
	if uuid.Validate(assigned.UserID) != nil || assigned.CustomRoleID != created.ID {
		t.Fatalf("wrong assignment: %+v", assigned)
	}
	reader := console.signIn(subject)
	if status := console.call(reader, http.MethodGet, "/api/v1/devices", "", nil); status != http.StatusOK {
		t.Fatalf("fleet read with custom grant returned %d", status)
	}
	assertStatus(console.browserRequest(reader, http.MethodGet, path, ""), http.StatusForbidden)
	console.confirmIdentityProvider(reader, subject)
	decode(post(reader, path, create, http.StatusForbidden), &denial)
	if denial.Error != "forbidden" {
		t.Fatalf("custom user received %q instead of a structural refusal", denial.Error)
	}

	// An existing person moves to the custom role in place, and their live
	// session takes its grants without signing in again.
	const existingSubject = "fixture-existing-person"
	var existing struct{ UserID string }
	decode(post(owner, "/api/v1/access/users", `{"subject":"`+existingSubject+`","role":"auditor"}`, http.StatusCreated), &existing)
	if uuid.Validate(existing.UserID) != nil || existing.UserID == assigned.UserID {
		t.Fatalf("wrong existing person: %+v", existing)
	}
	existingAccount := console.signIn(existingSubject)
	toCustom := `{"action":"change-role","customRoleId":"` + created.ID + `"}`
	if status := console.call(reader, http.MethodPatch, "/api/v1/access/users/"+existing.UserID, toCustom, nil); status != http.StatusForbidden {
		t.Fatalf("a custom role holder changed a role: %d", status)
	}
	if status := console.call(owner, http.MethodPatch, "/api/v1/access/users/"+existing.UserID, toCustom, nil); status != http.StatusNoContent {
		t.Fatalf("change an existing person to the custom role: %d", status)
	}
	if status := console.call(owner, http.MethodPatch, "/api/v1/access/users/"+existing.UserID, toCustom, nil); status != http.StatusConflict {
		t.Fatalf("repeat change to the same custom role: %d", status)
	}
	var changed struct {
		Role         authz.Role
		Capabilities []authz.Capability
	}
	if status := console.call(existingAccount, http.MethodGet, "/api/v1/session", "", &changed); status != http.StatusOK || changed.Role != authz.Custom || !slices.Equal(changed.Capabilities, []authz.Capability{authz.FleetRead}) {
		t.Fatalf("changed session: status %d role %q capabilities %v", status, changed.Role, changed.Capabilities)
	}
	if status := console.call(existingAccount, http.MethodGet, "/api/v1/devices", "", nil); status != http.StatusOK {
		t.Fatalf("fleet read after the change: %d", status)
	}
	post(owner, resource+"/retire", `{"expectedRevision":2}`, http.StatusConflict)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	for _, holder := range []string{assigned.UserID, existing.UserID} {
		if status := console.call(owner, http.MethodPatch, "/api/v1/access/users/"+holder, `{"action":"change-role","role":"auditor"}`, nil); status != http.StatusNoContent {
			t.Fatalf("unassign role: %d", status)
		}
	}
	post(owner, resource+"/retire", `{"expectedRevision":1}`, http.StatusConflict)
	post(owner, resource+"/retire", `{"expectedRevision":2}`, http.StatusOK)
	if len(list()) != 0 {
		t.Fatal("retired role still listed")
	}
	post(owner, "/api/v1/access/users", `{"subject":"fixture-unassignable","customRoleId":"`+created.ID+`"}`, http.StatusBadRequest)
	for event, subjectID := range map[audit.FoundationEventName]string{
		audit.CustomRoleCreated: created.ID, audit.CustomRoleUpdated: created.ID, audit.CustomRoleRetired: created.ID,
		audit.UserPreassigned: assigned.UserID,
	} {
		var count int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND actor_user_id=$2 AND subject_id=$3`, event, actor.UserID, subjectID).Scan(&count)
		if err != nil || count != 1 {
			t.Fatalf("audit %s: count=%d, want one; err=%v", event, count, err)
		}
	}
	var roleChanges int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND actor_user_id=$2 AND subject_id=$3`, audit.UserRoleChanged, actor.UserID, existing.UserID).Scan(&roleChanges); err != nil || roleChanges != 2 {
		t.Fatalf("existing person's role changes: events=%d err=%v; want the change to custom and back", roleChanges, err)
	}
	var mutations int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type LIKE 'access.role.%'`).Scan(&mutations); err != nil || mutations != 3 {
		t.Fatalf("refusals changed the audit: events=%d err=%v", mutations, err)
	}
}
