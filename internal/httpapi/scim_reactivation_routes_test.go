package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

// The mounted SCIM routes and reactivation (#1667 AC2). Only a request that
// itself carries active:true reinstates a disabled directory user. A missing
// active attribute never does, on PATCH, PUT or POST.

type scimDirectoryRoutes struct {
	t      *testing.T
	ctx    context.Context
	router http.Handler
	token  string
	pool   *pgxpool.Pool
	exec   func(query string, args ...any)
	count  func(query string, args ...any) int
}

func newSCIMDirectoryRoutes(t *testing.T) *scimDirectoryRoutes {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	harness := startSCIMRouteHarness(t)
	actor, _, _, _ := seedSCIMRouteIdentities(ctx, t, harness)
	service, err := scim.NewService(harness.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	token, err := service.RotateBearer(ctx, actor.session)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountSCIMRoutes(router, &SCIMRoutesConfig{Service: service, Sessions: actor, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	d := &scimDirectoryRoutes{t: t, ctx: ctx, router: router, token: token, pool: harness.ApplicationPool()}
	d.exec = func(query string, args ...any) {
		t.Helper()
		if _, err := harness.ApplicationPool().Exec(ctx, query, args...); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
	}
	d.count = func(query string, args ...any) int {
		t.Helper()
		var n int
		if err := harness.ApplicationPool().QueryRow(ctx, query, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		return n
	}
	for group, role := range map[string]scim.ProvisionedRole{"admins": scim.RoleAdmin, "auditors": scim.RoleAuditor} {
		if err := setFixtureMapping(ctx, service, actor.session, group, role); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

func (d *scimDirectoryRoutes) call(method, path, body string) *httptest.ResponseRecorder {
	return performSCIMRoute(d.router, method, path, body, "Bearer "+d.token)
}

func (d *scimDirectoryRoutes) want(status int, method, path, body string) *httptest.ResponseRecorder {
	d.t.Helper()
	response := d.call(method, path, body)
	if response.Code != status {
		d.t.Fatalf("%s %s status=%d body=%s, want %d", method, path, response.Code, response.Body.String(), status)
	}
	return response
}

// userDocument is a SCIM user resource; active "" leaves the attribute out.
func (d *scimDirectoryRoutes) userDocument(subject, name, active string) string {
	if active != "" {
		active = `,"active":` + active
	}
	return `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":"` + subject + `","userName":"` + subject + `@example.test","displayName":"` + name + `"` + active + `}`
}

func (d *scimDirectoryRoutes) patchDocument(operations string) string {
	return `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[` + operations + `]}`
}

func (d *scimDirectoryRoutes) members(group string, ids ...string) {
	d.t.Helper()
	values := make([]string, 0, len(ids))
	for _, id := range ids {
		values = append(values, `{"value":"`+id+`"}`)
	}
	d.want(http.StatusOK, http.MethodPut, "/scim/v2/Groups/"+group, `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"`+group+`","members":[`+strings.Join(values, ",")+`]}`)
}

func (d *scimDirectoryRoutes) create(subject string) (resource string, user uuid.UUID) {
	d.t.Helper()
	response := d.want(http.StatusCreated, http.MethodPost, "/scim/v2/Users", d.userDocument(subject, "Ada Example", "true"))
	var created struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &created); err != nil || created.ID == "" {
		d.t.Fatalf("create resource: %v", err)
	}
	return created.ID, d.userOf(created.ID)
}

func (d *scimDirectoryRoutes) userOf(resource string) uuid.UUID {
	d.t.Helper()
	var user uuid.UUID
	if err := d.pool.QueryRow(d.ctx, `SELECT user_id FROM scim_identities WHERE id=$1`, resource).Scan(&user); err != nil {
		d.t.Fatal(err)
	}
	return user
}

// seedAuthority gives the user a live session and API token.
func (d *scimDirectoryRoutes) seedAuthority(user uuid.UUID) (session, token uuid.UUID) {
	d.t.Helper()
	session, token = uuid.New(), uuid.New()
	d.exec(`INSERT INTO sessions (id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) SELECT $1::uuid,$2::uuid,'general',i.id,sha256(convert_to('t'||$1::uuid::text,'UTF8')),sha256(convert_to('c'||$1::uuid::text,'UTF8')),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours' FROM oidc_identities i WHERE i.user_id=$2`, session, user)
	d.exec(`INSERT INTO api_tokens (id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES ($1::uuid,'automation',sha256(convert_to($1::uuid::text,'UTF8')),$2,clock_timestamp(),clock_timestamp()+interval '1 day')`, token, user)
	d.exec(`INSERT INTO api_token_scopes (token_id,scope) VALUES ($1,'fleet-config:apply')`, token)
	return session, token
}

// wantLocal asserts the local account state and role ("" is no role).
func (d *scimDirectoryRoutes) wantLocal(when string, user uuid.UUID, state, role string) {
	d.t.Helper()
	if d.count(`SELECT count(*) FROM users WHERE id=$1 AND state=$2 AND COALESCE((SELECT role FROM access_assignments WHERE user_id=$1),'')=$3`, user, state, role) != 1 {
		d.t.Fatalf("%s: the local account is not %s with role %q", when, state, role)
	}
}

func (d *scimDirectoryRoutes) wantEnded(when string, session, token uuid.UUID) {
	d.t.Helper()
	if d.count(`SELECT count(*) FROM sessions WHERE id=$1 AND revoked_at IS NULL`, session) != 0 || d.count(`SELECT count(*) FROM api_tokens WHERE id=$1 AND revoked_at IS NULL`, token) != 0 {
		d.t.Fatalf("%s: a session or API token is live", when)
	}
}

func TestDeactivationEndsAuthorityAndOnlyAnExplicitActiveUpdateReactivates(t *testing.T) {
	t.Parallel()
	d := newSCIMDirectoryRoutes(t)
	for _, group := range []string{"admins", "auditors"} {
		d.want(http.StatusCreated, http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"`+group+`","displayName":"`+group+`","members":[]}`)
	}
	resource, user := d.create("lifecycle-subject")
	path := "/scim/v2/Users/" + resource
	d.members("admins", resource)
	d.wantLocal("mapped", user, "active", "admin")
	session, token := d.seedAuthority(user)
	d.want(http.StatusNoContent, http.MethodDelete, path, "")
	d.wantLocal("after DELETE", user, "disabled", "admin")
	d.wantEnded("after DELETE", session, token)

	// Attribute updates without an active attribute keep the user deactivated,
	// answer with the truth and still apply the attributes.
	updates := []struct{ name, method, path, body string }{
		{"PATCH displayName", http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"displayName","value":"Patched Name"}`)},
		{"PATCH userName", http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"userName","value":"patched@example.test"}`)},
		{"PUT without active", http.MethodPut, path, d.userDocument("lifecycle-subject", "Put Name", "")},
		{"PUT with active null", http.MethodPut, path, d.userDocument("lifecycle-subject", "Put Null", "null")},
		{"POST without active", http.MethodPost, "/scim/v2/Users", d.userDocument("lifecycle-subject", "Post Name", "")},
	}
	for _, update := range updates {
		response := d.call(update.method, update.path, update.body)
		var answer struct {
			Active *bool `json:"active"`
		}
		if response.Code/100 != 2 || json.Unmarshal(response.Body.Bytes(), &answer) != nil || answer.Active == nil || *answer.Active {
			t.Fatalf("%s of a deactivated user: status=%d body=%s, want it accepted and still inactive", update.name, response.Code, response.Body.String())
		}
		d.wantLocal(update.name, user, "disabled", "admin")
		if d.count(`SELECT count(*) FROM scim_identities WHERE id=$1 AND active`, resource) != 0 || d.count(`SELECT count(*) FROM oidc_identities WHERE user_id=$1 AND state='active'`, user) != 0 {
			t.Fatalf("%s reactivated the directory or sign-in identity", update.name)
		}
	}
	if d.count(`SELECT count(*) FROM users WHERE id=$1 AND display_name='Post Name'`, user) != 1 {
		t.Fatal("an attribute update of a deactivated user was dropped")
	}
	if d.count(`SELECT count(*) FROM audit_events WHERE event_type='scim.user.reactivated' AND subject_id=$1`, user) != 0 {
		t.Fatal("an attribute update was audited as a reactivation")
	}

	// Group activity never reactivates anyone, and a deactivated user joins no group.
	d.members("admins")
	d.wantLocal("a group change", user, "disabled", "")
	d.want(http.StatusBadRequest, http.MethodPut, "/scim/v2/Groups/auditors", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"auditors","members":[{"value":"`+resource+`"}]}`)

	// Every explicit form reactivates, with only the currently mapped role (none
	// now) and never a revoked token or ended session.
	explicit := []struct{ name, method, path, body string }{
		{"PATCH active true", http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"active","value":true}`)},
		{"PUT active true", http.MethodPut, path, d.userDocument("lifecycle-subject", "Ada Example", "true")},
		{"POST active true", http.MethodPost, "/scim/v2/Users", d.userDocument("lifecycle-subject", "Ada Example", "true")},
	}
	for _, update := range explicit {
		response := d.call(update.method, update.path, update.body)
		if response.Code/100 != 2 || !strings.Contains(response.Body.String(), `"active":true`) {
			t.Fatalf("%s: status=%d body=%s", update.name, response.Code, response.Body.String())
		}
		d.wantLocal(update.name, user, "active", "")
		d.wantEnded(update.name, session, token)
		d.want(http.StatusNoContent, http.MethodDelete, path, "")
	}
	d.want(http.StatusOK, http.MethodPatch, path, explicit[0].body)
	d.members("auditors", resource)
	d.wantLocal("mapped again", user, "active", "auditor")
}

// An Access Disable of a directory user leaves its SCIM identity active, so a
// routine name sync must not undo it. Only an explicit active:true does, which
// Access warns about.
func TestANameSyncNeverUndoesAnAccessDisable(t *testing.T) {
	t.Parallel()
	d := newSCIMDirectoryRoutes(t)
	d.want(http.StatusCreated, http.MethodPost, "/scim/v2/Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"admins","displayName":"admins","members":[]}`)
	resource, user := d.create("contained-subject")
	path := "/scim/v2/Users/" + resource
	d.members("admins", resource)
	d.exec(`UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, user)
	for _, update := range []struct{ name, method, path, body string }{
		{"PATCH displayName", http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"displayName","value":"Patched Name"}`)},
		{"PATCH userName", http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"userName","value":"patched@example.test"}`)},
		{"PUT without active", http.MethodPut, path, d.userDocument("contained-subject", "Put Name", "")},
		{"POST without active", http.MethodPost, "/scim/v2/Users", d.userDocument("contained-subject", "Post Name", "")},
	} {
		if response := d.call(update.method, update.path, update.body); response.Code/100 != 2 {
			t.Fatalf("%s: status=%d body=%s", update.name, response.Code, response.Body.String())
		}
		d.wantLocal(update.name, user, "disabled", "admin")
	}
	d.members("admins", resource)
	d.wantLocal("a group sync", user, "disabled", "admin")
	if d.count(`SELECT count(*) FROM audit_events WHERE event_type='scim.user.reactivated' AND subject_id=$1`, user) != 0 {
		t.Fatal("an attribute update was audited as a reactivation")
	}
	d.want(http.StatusOK, http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"active","value":true}`))
	d.wantLocal("an explicit active update", user, "active", "admin")
	// A removed tombstone is terminal even for an explicit active update.
	d.exec(`UPDATE users SET state='disabled',disabled_at=clock_timestamp(),removed_at=clock_timestamp() WHERE id=$1`, user)
	d.want(http.StatusConflict, http.MethodPatch, path, d.patchDocument(`{"op":"replace","path":"active","value":true}`))
	d.wantLocal("a removed tombstone", user, "disabled", "admin")
}

// A request whose bearer is rotated while it queues behind the Owner lock is
// refused as unauthorised and changes nothing (#1667).
func TestSCIMRequestQueuedBehindARotationIsUnauthorised(t *testing.T) {
	t.Parallel()
	d := newSCIMDirectoryRoutes(t)
	holder, err := d.pool.Begin(d.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(d.ctx)) }()
	if err := auth.AcquireOwnerInvariantLock(d.ctx, holder); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- d.call(http.MethodPost, "/scim/v2/Users", d.userDocument("queued-subject", "Queued", "true"))
	}()
	for deadline := time.Now().Add(10 * time.Second); d.count(`SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query ~ 'pg_advisory_xact_lock'`) == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the SCIM request never queued behind the Owner lock")
		}
	}
	if _, err := holder.Exec(d.ctx, `UPDATE scim_bearer_credentials SET state='retired',retired_at=clock_timestamp() WHERE state='active'`); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(d.ctx); err != nil {
		t.Fatal(err)
	}
	if response := <-done; response.Code != http.StatusUnauthorized {
		t.Fatalf("queued request status=%d body=%s, want 401", response.Code, response.Body.String())
	}
	if d.count(`SELECT count(*) FROM oidc_identities WHERE subject='queued-subject'`) != 0 {
		t.Fatal("a request with a rotated bearer provisioned a user")
	}
}
