package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/managedscript"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// scriptRoleFixture serves the script routes behind the serving router's route
// authority and device group boundaries, with real sessions and a real agent
// credential.
type scriptRoleFixture struct {
	t       *testing.T
	ctx     context.Context
	harness *testdb.Harness
	router  http.Handler
	tokens  *apitoken.Service
}

// scriptCaller is a signed-in person, or an agent credential when bearer is set.
type scriptCaller struct {
	name          string
	session       auth.Session
	token, csrf   []byte
	bearer, agent string
}

func startScriptRoleFixture(t *testing.T) *scriptRoleFixture {
	t.Helper()
	return newScriptRoleFixture(t, startAPITokenHarness(t))
}

func newScriptRoleFixture(t *testing.T, h *testdb.Harness) *scriptRoleFixture {
	t.Helper()
	tokens, err := apitoken.NewServiceWithRateLimit(h.ApplicationPool(), apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(h.ApplicationPool())
	router := chi.NewRouter()
	var registry routeAuthorityRegistry
	router.Use(routeAuthorityBoundary(router, &registry))
	router.Use(deviceGroupScopeBoundary(sessions))
	router.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, r.WithContext(contextWithAgentAuthority(r.Context(), tokens)))
		})
	})
	if err := MountManagedScriptRoutes(router, &ManagedScriptRoutesConfig{
		Sessions: sessions, Service: managedscript.NewService(h.ApplicationPool()), ExpectedOrigin: ownerOperationTestOrigin, RequestBytes: managedscript.RequestBytes(),
	}); err != nil {
		t.Fatal(err)
	}
	if registry, err = compileRouteAuthority(router, routeAuthorityManifest); err != nil {
		t.Fatal(err)
	}
	return &scriptRoleFixture{t: t, ctx: t.Context(), harness: h, router: router, tokens: tokens}
}

func (f *scriptRoleFixture) person(role authz.Role) scriptCaller {
	f.t.Helper()
	caller := scriptCaller{name: string(role), session: seedAPITokenBrowserSession(f.ctx, f.t, f.harness, role), token: make([]byte, 32), csrf: make([]byte, 32)}
	_, _ = rand.Read(caller.token)
	_, _ = rand.Read(caller.csrf)
	token, csrf := profileRemovalHTTPDigest("brewmdm.session-token/v1", caller.token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", caller.csrf)
	if _, err := f.harness.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, caller.session.ID, token[:], csrf[:]); err != nil {
		f.t.Fatal(err)
	}
	return caller
}

func (f *scriptRoleFixture) agentOf(owner scriptCaller) scriptCaller {
	f.t.Helper()
	minted, err := f.tokens.Mint(f.ctx, owner.session, apitoken.MintInput{Name: "script agent", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		f.t.Fatal(err)
	}
	return scriptCaller{name: "agent credential", session: owner.session, bearer: minted.Secret, agent: minted.Token.ID}
}

func (f *scriptRoleFixture) device(owner scriptCaller, name string) string {
	f.t.Helper()
	id := uuid.New()
	if _, err := f.harness.ApplicationPool().Exec(f.ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, id, name, owner.session.UserID); err != nil {
		f.t.Fatal(err)
	}
	return id.String()
}

func (f *scriptRoleFixture) group(owner scriptCaller, name string, members ...string) string {
	f.t.Helper()
	id := uuid.New()
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, id, name, owner.session.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, id, name, bytes.Repeat([]byte{1}, 32), owner.session.UserID); err != nil {
			return err
		}
		for _, member := range members {
			if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, id, member); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		f.t.Fatal(err)
	}
	return id.String()
}

func (f *scriptRoleFixture) call(caller scriptCaller, method, path string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	raw := ""
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			f.t.Fatal(err)
		}
		raw = string(encoded)
	}
	request := httptest.NewRequest(method, path, strings.NewReader(raw)).WithContext(f.ctx)
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
	}
	if caller.bearer != "" {
		request.Header.Set("Authorization", "Bearer "+caller.bearer)
	} else {
		csrf := base64.RawURLEncoding.EncodeToString(caller.csrf)
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(caller.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.Header.Set("X-CSRF-Token", csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Origin", ownerOperationTestOrigin)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	return response
}

// want calls a route and requires its status. It decodes a script answer.
func (f *scriptRoleFixture) want(status int, caller scriptCaller, method, path string, body any) scriptRoleView {
	f.t.Helper()
	response := f.call(caller, method, path, body)
	if response.Code != status {
		f.t.Fatalf("%s: %s %s = %d, want %d: %s", caller.name, method, path, response.Code, status, response.Body)
	}
	var view scriptRoleView
	if status < 300 && response.Body.Len() > 0 {
		if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
			f.t.Fatal(err)
		}
	}
	return view
}

type scriptRoleView struct {
	ID                     string `json:"id"`
	LatestRevision         int64  `json:"latestRevision"`
	LatestRevisionApproved bool   `json:"latestRevisionApproved"`
	Revisions              []struct {
		Body string `json:"body"`
	} `json:"revisions"`
	Items []struct {
		ID                     string `json:"id"`
		LatestRevisionApproved bool   `json:"latestRevisionApproved"`
	} `json:"items"`
}

// state is everything a script write leaves behind, audit events included.
func (f *scriptRoleFixture) state() string {
	f.t.Helper()
	var out strings.Builder
	for _, query := range []string{
		`SELECT coalesce(string_agg(row_to_json(x)::text,'|' ORDER BY x.id),'') FROM managed_scripts x`,
		`SELECT coalesce(string_agg(row_to_json(x)::text,'|' ORDER BY x.script_id,x.revision),'') FROM managed_script_revisions x`,
		`SELECT coalesce(string_agg(row_to_json(x)::text,'|' ORDER BY x.id),'') FROM managed_script_assignments x`,
		`SELECT coalesce(string_agg(row_to_json(x)::text,'|' ORDER BY x.id),'') FROM managed_script_run_requests x`,
		`SELECT count(*)::text FROM audit_events WHERE event_type LIKE 'managed-script.%'`,
	} {
		var value string
		if err := f.harness.AdminPool().QueryRow(f.ctx, query).Scan(&value); err != nil {
			f.t.Fatal(err)
		}
		out.WriteString(value + "\n")
	}
	return out.String()
}

// audited counts the script's events of one type that name the caller: the
// person with their session, or the credential's issuer with the credential.
func (f *scriptRoleFixture) audited(caller scriptCaller, event, script string) int {
	f.t.Helper()
	member, value := "sessionId", caller.session.ID
	if caller.bearer != "" {
		member, value = "agentCredentialId", caller.agent
	}
	var count int
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2 AND actor_user_id=$3 AND data->>$4=$5`,
		event, script, caller.session.UserID, member, value).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

func (f *scriptRoleFixture) openRequests(caller scriptCaller, script string) int {
	f.t.Helper()
	var count int
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM managed_script_run_requests WHERE script_id=$1 AND requested_by_user_id=$2 AND origin='run-now' AND completed_at IS NULL`, script, caller.session.UserID).Scan(&count); err != nil {
		f.t.Fatal(err)
	}
	return count
}

const scriptRoleLibrary = "/api/v1/scripts"

func scriptRoleDraft() managedscript.Draft {
	return managedscript.Draft{Interpreter: "zsh", ExecutionContext: managedscript.ContextRoot, Body: "# role fixture", Parameters: []managedscript.Parameter{}, TimeoutMilliseconds: 10000, OutputBytesPerStream: 4096}
}

func scriptRoleCreate(name string) managedscript.CreateInput {
	return managedscript.CreateInput{Name: name, Draft: scriptRoleDraft()}
}

func scriptRoleApproval(group string, revision int64) map[string]any {
	return map[string]any{"assignments": []managedscript.AssignmentInput{{ApprovedRevision: revision, GroupID: group, Frequency: managedscript.FrequencyOnDemand}}}
}

func scriptRoleRun(revision int64, devices ...string) map[string]any {
	return map[string]any{"deviceIds": devices, "approvedRevision": revision}
}

// Owners, Admins and an Owner's agent credential write, approve, assign, run
// and archive. Each event names who did it.
func TestManagedScriptWritersOverHTTP(t *testing.T) {
	t.Parallel()
	f := startScriptRoleFixture(t)
	owner := f.person(authz.Owner)
	device := f.device(owner, "Writer Mac")
	group := f.group(owner, "Writer group", device)
	for _, caller := range []scriptCaller{owner, f.person(authz.Admin), f.agentOf(owner)} {
		t.Run(caller.name, func(t *testing.T) {
			f := *f
			f.t = t
			script := f.want(http.StatusCreated, caller, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Written by "+caller.name))
			path := scriptRoleLibrary + "/" + script.ID
			f.want(http.StatusOK, caller, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 1))
			f.want(http.StatusOK, caller, http.MethodGet, scriptRoleLibrary, nil)
			if got := f.want(http.StatusOK, caller, http.MethodGet, path, nil); !got.LatestRevisionApproved {
				t.Error("the assigned revision is not reported as approved")
			}
			if got := f.want(http.StatusCreated, caller, http.MethodPost, path+"/revisions", scriptRoleDraft()); got.LatestRevision != 2 || got.LatestRevisionApproved {
				t.Errorf("new revision = %+v, want an unapproved revision 2", got)
			}
			// Naming the reviewed revision approves it for this request alone.
			f.want(http.StatusCreated, caller, http.MethodPost, path+"/runs", scriptRoleRun(2, device))
			f.want(http.StatusOK, caller, http.MethodGet, path+"/runs", nil)
			f.want(http.StatusOK, caller, http.MethodGet, "/api/v1/devices/"+device+"/script-runs", nil)
			f.want(http.StatusNoContent, caller, http.MethodPost, path+"/archive", map[string]any{})
			// Assigned, ended by the new revision, then archived.
			for event, want := range map[string]int{"managed-script.revision-created": 2, "managed-script.assignment-changed": 3, "managed-script.run-requested": 1} {
				if got := f.audited(caller, event, script.ID); got != want {
					t.Errorf("%s events naming the caller = %d, want %d", event, got, want)
				}
			}
		})
	}
}

// An Operator reads scripts and runs only the approved, current revision.
func TestManagedScriptOperatorRunsOnlyApprovedOverHTTP(t *testing.T) {
	t.Parallel()
	f := startScriptRoleFixture(t)
	owner, admin, operator := f.person(authz.Owner), f.person(authz.Admin), f.person(authz.Operator)
	device := f.device(owner, "Operator Mac")
	group := f.group(owner, "Operator group", device)
	create := func(name string) string {
		return f.want(http.StatusCreated, admin, http.MethodPost, scriptRoleLibrary, scriptRoleCreate(name)).ID
	}
	approved, unapproved := create("Approved"), create("Unapproved")
	path := scriptRoleLibrary + "/" + approved
	f.want(http.StatusOK, admin, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 1))

	listed := map[string]bool{}
	for _, item := range f.want(http.StatusOK, operator, http.MethodGet, scriptRoleLibrary, nil).Items {
		listed[item.ID] = item.LatestRevisionApproved
	}
	if len(listed) != 2 || !listed[approved] || listed[unapproved] {
		t.Fatalf("operator list approval = %v", listed)
	}
	if got := f.want(http.StatusOK, operator, http.MethodGet, path, nil); len(got.Revisions) != 1 || got.Revisions[0].Body != "# role fixture" {
		t.Fatalf("operator detail = %+v", got)
	}
	f.want(http.StatusOK, operator, http.MethodGet, path+"/runs", nil)
	f.want(http.StatusOK, operator, http.MethodGet, "/api/v1/devices/"+device+"/script-runs", nil)

	refused := func(status int, method, target string, body any) {
		t.Helper()
		before := f.state()
		f.want(status, operator, method, target, body)
		if f.state() != before {
			t.Fatalf("refused %s %s left an effect", method, target)
		}
	}
	refused(http.StatusForbidden, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Not mine"))
	refused(http.StatusForbidden, http.MethodPost, path+"/revisions", scriptRoleDraft())
	refused(http.StatusForbidden, http.MethodPut, path+"/assignments", map[string]any{"assignments": []any{}})
	refused(http.StatusForbidden, http.MethodPut, scriptRoleLibrary+"/"+unapproved+"/assignments", scriptRoleApproval(group, 1))
	refused(http.StatusForbidden, http.MethodPost, path+"/archive", map[string]any{})
	refused(http.StatusForbidden, http.MethodPost, scriptRoleLibrary+"/"+unapproved+"/runs", scriptRoleRun(1, device))
	refused(http.StatusNotFound, http.MethodPost, path+"/runs", scriptRoleRun(1, uuid.NewString()))

	f.want(http.StatusCreated, operator, http.MethodPost, path+"/runs", scriptRoleRun(1, device))
	if f.openRequests(operator, approved) != 1 || f.audited(operator, "managed-script.run-requested", approved) != 1 {
		t.Fatal("the operator's run was not queued and audited under their name")
	}

	// An Admin's run now approves one request, never the script for others.
	f.want(http.StatusCreated, admin, http.MethodPost, scriptRoleLibrary+"/"+unapproved+"/runs", scriptRoleRun(1, device))
	refused(http.StatusForbidden, http.MethodPost, scriptRoleLibrary+"/"+unapproved+"/runs", scriptRoleRun(1, device))

	// A new revision needs its own approval, and the old one no longer runs.
	f.want(http.StatusCreated, admin, http.MethodPost, path+"/revisions", scriptRoleDraft())
	refused(http.StatusBadRequest, http.MethodPost, path+"/runs", scriptRoleRun(1, device))
	refused(http.StatusForbidden, http.MethodPost, path+"/runs", scriptRoleRun(2, device))
	f.want(http.StatusOK, admin, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 2))
	f.want(http.StatusCreated, operator, http.MethodPost, path+"/runs", scriptRoleRun(2, device))

	// Withdrawing approval ends the operator's waiting runs. A run an Admin
	// approved for themselves stays, also where an operator had queued it first.
	second := f.device(owner, "Admin Mac")
	f.want(http.StatusCreated, operator, http.MethodPost, path+"/runs", scriptRoleRun(2, second))
	f.want(http.StatusCreated, admin, http.MethodPost, path+"/runs", scriptRoleRun(2, second))
	f.want(http.StatusCreated, operator, http.MethodPost, path+"/runs", scriptRoleRun(2, second))
	if theirs := f.openRequests(admin, approved); theirs != 1 {
		t.Fatalf("the Admin's run on a Mac an operator had queued = %d requests, want 1", theirs)
	}
	f.want(http.StatusOK, admin, http.MethodPut, path+"/assignments", map[string]any{"assignments": []any{}})
	if own, theirs := f.openRequests(operator, approved), f.openRequests(admin, approved); own != 0 || theirs != 1 {
		t.Fatalf("after withdrawal operator requests = %d, admin requests = %d, want 0 and 1", own, theirs)
	}
	refused(http.StatusForbidden, http.MethodPost, path+"/runs", scriptRoleRun(2, device))

	f.want(http.StatusOK, admin, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 2))
	f.want(http.StatusNoContent, admin, http.MethodPost, path+"/archive", map[string]any{})
	refused(http.StatusNotFound, http.MethodPost, path+"/runs", scriptRoleRun(2, device))
}

func (f *scriptRoleFixture) promote(actor auth.Session, user string) error {
	pool := f.harness.ApplicationPool()
	var projection access.AssignmentProjection
	if err := pgx.BeginTxFunc(f.ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		projection, err = access.ReadAssignments(f.ctx, tx, user)
		return err
	}); err != nil {
		return err
	}
	_, err := access.NewService(pool, audit.NewPostgresAppender()).SetAssignments(f.ctx, actor, user, access.AssignmentSet{ExpectedVersion: projection.Version, Assignments: []access.RoleChoice{{Role: authz.Admin, Scope: access.Scope{Kind: "fleet"}}}})
	return err
}

// What allowed a request is settled when it is made. An Operator who becomes an
// Admin has not approved the run that they queued before. The run that they
// queue as an Admin is their own approval, and stays.
func TestPromotionDoesNotKeepARunAfterWithdrawal(t *testing.T) {
	t.Parallel()
	f := startScriptRoleFixture(t)
	owner, person := f.person(authz.Owner), f.person(authz.Operator)
	relied, own := f.device(owner, "Relies on the approval"), f.device(owner, "Has its own")
	script := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Promotion")).ID
	path := scriptRoleLibrary + "/" + script
	f.want(http.StatusOK, owner, http.MethodPut, path+"/assignments", scriptRoleApproval(f.group(owner, "Promotion group", relied), 1))
	f.want(http.StatusCreated, person, http.MethodPost, path+"/runs", scriptRoleRun(1, relied))

	if err := f.promote(owner.session, person.session.UserID); err != nil {
		t.Fatal(err)
	}
	f.want(http.StatusCreated, person, http.MethodPost, path+"/runs", scriptRoleRun(1, own))
	f.want(http.StatusOK, owner, http.MethodPut, path+"/assignments", map[string]any{"assignments": []any{}})
	for device, want := range map[string]int{relied: 0, own: 1} {
		var open int
		if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM managed_script_run_requests WHERE script_id=$1 AND device_id=$2 AND completed_at IS NULL`, script, device).Scan(&open); err != nil {
			t.Fatal(err)
		}
		if open != want {
			t.Errorf("after the withdrawal, device %s has %d open runs, want %d", device, open, want)
		}
	}
}

// afterOpenRunsRead calls its function once, when a transaction has read the open
// runs that it may end.
type afterOpenRunsRead struct {
	call  func()
	calls int
}

type openRunsRead struct{}

func (*afterOpenRunsRead) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, openRunsRead{}, strings.HasPrefix(data.SQL, "SELECT") && strings.Contains(data.SQL, "FROM managed_script_run_requests q WHERE q.script_id=$1 AND q.origin='run-now'"))
}

func (a *afterOpenRunsRead) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if matched, _ := ctx.Value(openRunsRead{}).(bool); matched {
		if a.calls++; a.calls == 1 {
			a.call()
		}
	}
}

// A promotion can commit while a withdrawal is under way. The person's run still
// ends, because their role changed after they asked for it. A run that expired is
// over already, so the withdrawal leaves it alone.
func TestPromotionDuringWithdrawalDoesNotKeepARun(t *testing.T) {
	t.Parallel()
	f := startScriptRoleFixture(t)
	owner, promoter, person := f.person(authz.Owner), f.person(authz.Owner), f.person(authz.Operator)
	relied, late := f.device(owner, "Relies on the approval"), f.device(owner, "Expired")
	script := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Promotion race")).ID
	path := scriptRoleLibrary + "/" + script
	f.want(http.StatusOK, owner, http.MethodPut, path+"/assignments", scriptRoleApproval(f.group(owner, "Race group", relied, late), 1))
	f.want(http.StatusCreated, person, http.MethodPost, path+"/runs", scriptRoleRun(1, relied, late))
	if tag, err := f.harness.AdminPool().Exec(f.ctx, `UPDATE managed_script_run_requests SET requested_at=requested_at-interval '365 days',expires_at=requested_at-interval '1 day' WHERE script_id=$1 AND device_id=$2`, script, late); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("expire a run: %v", err)
	}

	var promoted error
	trace := &afterOpenRunsRead{call: func() {
		promoted = f.promote(promoter.session, person.session.UserID)
	}}
	config := f.harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if _, err := managedscript.NewService(pool).SetAssignments(f.ctx, owner.session, script, nil); err != nil {
		t.Fatal(err)
	}
	if trace.calls != 1 || promoted != nil {
		t.Fatalf("the promotion ran %d times during the withdrawal: %v", trace.calls, promoted)
	}
	for device, want := range map[string]int{relied: 0, late: 1} {
		var open int
		if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM managed_script_run_requests WHERE script_id=$1 AND device_id=$2 AND completed_at IS NULL`, script, device).Scan(&open); err != nil {
			t.Fatal(err)
		}
		if open != want {
			t.Errorf("after the withdrawal, device %s has %d runs without an end, want %d", device, open, want)
		}
	}
}

// An Operator limited to device groups lists and reads approved scripts with
// scoped detail (without bodies, drafts or edits), runs them on their own
// devices alone, and an Auditor reaches no script route.
func TestManagedScriptScopedOperatorAndAuditorOverHTTP(t *testing.T) {
	t.Parallel()
	f := startScriptRoleFixture(t)
	owner, operator, auditor := f.person(authz.Owner), f.person(authz.Operator), f.person(authz.Auditor)
	inside, outside := f.device(owner, "Inside Mac"), f.device(owner, "Outside Mac")
	group := f.group(owner, "Scoped group", inside)
	script := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Scoped")).ID
	draft := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Draft only")).ID
	path := scriptRoleLibrary + "/" + script
	f.want(http.StatusOK, owner, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 1))
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, operator.session.UserID, owner.session.UserID); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, operator.session.UserID, group)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	refused := func(status int, caller scriptCaller, method, target string, body any) {
		t.Helper()
		before := f.state()
		f.want(status, caller, method, target, body)
		if f.state() != before {
			t.Fatalf("refused %s %s left an effect", method, target)
		}
	}
	refused(http.StatusForbidden, operator, http.MethodPost, path+"/runs", scriptRoleRun(1, outside))
	refused(http.StatusForbidden, operator, http.MethodPost, path+"/runs", scriptRoleRun(1, inside, outside))
	refused(http.StatusNotFound, operator, http.MethodGet, "/api/v1/devices/"+outside+"/script-runs", nil)
	refused(http.StatusNotFound, operator, http.MethodGet, scriptRoleLibrary+"/"+draft, nil)
	refused(http.StatusNotFound, operator, http.MethodGet, scriptRoleLibrary+"/"+draft+"/runs", nil)
	refused(http.StatusForbidden, operator, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Scoped create"))
	refused(http.StatusForbidden, operator, http.MethodPost, path+"/revisions", scriptRoleDraft())
	refused(http.StatusForbidden, operator, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 1))
	refused(http.StatusForbidden, operator, http.MethodPost, path+"/archive", map[string]any{})

	listed := f.want(http.StatusOK, operator, http.MethodGet, scriptRoleLibrary, nil)
	if len(listed.Items) != 1 || listed.Items[0].ID != script || !listed.Items[0].LatestRevisionApproved {
		t.Fatalf("scoped operator list = %+v, want only approved %s", listed.Items, script)
	}
	detail := f.want(http.StatusOK, operator, http.MethodGet, path, nil)
	if detail.ID != script || !detail.LatestRevisionApproved || len(detail.Revisions) != 1 || detail.Revisions[0].Body != "" {
		t.Fatalf("scoped operator detail = %+v, want approved latest revision without body", detail)
	}
	f.want(http.StatusOK, operator, http.MethodGet, path+"/runs", nil)
	f.want(http.StatusOK, operator, http.MethodGet, "/api/v1/devices/"+inside+"/script-runs", nil)
	f.want(http.StatusCreated, operator, http.MethodPost, path+"/runs", scriptRoleRun(1, inside))

	for _, call := range []struct {
		method, path string
		body         any
	}{
		{http.MethodGet, scriptRoleLibrary, nil},
		{http.MethodGet, path, nil},
		{http.MethodGet, path + "/runs", nil},
		{http.MethodGet, "/api/v1/devices/" + inside + "/script-runs", nil},
		{http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Audited")},
		{http.MethodPost, path + "/revisions", scriptRoleDraft()},
		{http.MethodPut, path + "/assignments", scriptRoleApproval(group, 1)},
		{http.MethodPost, path + "/archive", map[string]any{}},
		{http.MethodPost, path + "/runs", scriptRoleRun(1, inside)},
	} {
		refused(http.StatusForbidden, auditor, call.method, call.path, call.body)
	}
}

// Issue #88 AC1, AC2 and AC4: an office-only Operator discovers a script whose
// only approval is a lab assignment, sees only scoped counts and office results
// with no lab group name, draft, body or lab output, queues Run now on an
// office Mac with linked approval and target assignment audit evidence, and is
// refused without side effects for unapproved, one-off, package-step,
// superseded, archived, out-of-reach or mixed-batch requests.
func TestManagedScriptLabApprovalOfficeOperatorHTTP(t *testing.T) {
	t.Parallel()
	work := newScriptWorkFixture(t)
	work.reportRunner(t, work.other)
	f := newScriptRoleFixture(t, work.h)
	owner, admin, officeOp := f.person(authz.Owner), f.person(authz.Admin), f.person(authz.Operator)
	labMac := f.device(owner, "Lab Mac")
	officeMac := work.other.id
	labGroup := f.group(owner, "Secret Lab Group", labMac)
	officeGroup := f.group(owner, "Office Group", officeMac)

	var officeAssignmentID uuid.UUID
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, officeOp.session.UserID, owner.session.UserID); err != nil {
			return err
		}
		return tx.QueryRow(f.ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id)
			SELECT id,$2 FROM access_assignments WHERE user_id=$1 RETURNING assignment_id`, officeOp.session.UserID, officeGroup).Scan(&officeAssignmentID)
	}); err != nil {
		t.Fatal(err)
	}
	if officeAssignmentID.String() == officeOp.session.UserID {
		t.Fatal("office role assignment must have a distinct ID from its user")
	}

	secretDraft := managedscript.Draft{
		Interpreter:          "zsh",
		ExecutionContext:     managedscript.ContextRoot,
		Body:                 "echo SECRET-LAB-SCRIPT-BODY",
		Parameters:           []managedscript.Parameter{{Name: "PARAM_MODE", Value: "SECRET-PARAM-VALUE"}},
		TimeoutMilliseconds:  10000,
		OutputBytesPerStream: 4096,
	}
	approved := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, managedscript.CreateInput{
		Name: "Lab Approved Script", Description: "Approved in lab only", Draft: secretDraft,
	}).ID
	draft := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Unapproved Draft")).ID
	oneOff := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("One-off Admin Script")).ID
	pkgStep := f.want(http.StatusCreated, owner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Package Step Script")).ID

	approvedPath := scriptRoleLibrary + "/" + approved
	f.want(http.StatusOK, owner, http.MethodPut, approvedPath+"/assignments", scriptRoleApproval(labGroup, 1))

	// Look up the exact lab approving assignment ID for AC4 audit checks.
	var labApprovalID uuid.UUID
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT id FROM managed_script_assignments
		WHERE script_id=$1 AND group_id=$2 AND removed_at IS NULL AND approved_revision=1`, approved, labGroup).Scan(&labApprovalID); err != nil {
		t.Fatalf("read lab approval id: %v", err)
	}

	// Admin one-off Run now approves only that request, never the script for others.
	f.want(http.StatusCreated, admin, http.MethodPost, scriptRoleLibrary+"/"+oneOff+"/runs", scriptRoleRun(1, officeMac))

	// Package-step approval authorises only the catalogue step, never Run now.
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		scriptUUID := uuid.MustParse(pkgStep)
		if err := managedscript.ApproveForCatalogue(f.ctx, tx, scriptUUID, 1); err != nil {
			return err
		}
		_, err := managedscript.QueueForCatalogue(f.ctx, tx, uuid.MustParse(officeMac), scriptUUID, 1, time.Now().UTC())
		return err
	}); err != nil {
		t.Fatalf("seed package-step approval: %v", err)
	}

	// Seed one recorded run on labMac (failed, lab-only output) and one on
	// officeMac (succeeded, office output) to verify scoped counts and output isolation.
	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		now := time.Now().UTC()
		for _, sample := range []struct {
			deviceID string
			exitCode int16
			stdout   string
		}{
			{labMac, 1, "LAB-ONLY-SECRET-OUTPUT"},
			{officeMac, 0, "OFFICE-VISIBLE-OUTPUT"},
		} {
			docID, entryID := uuid.New(), uuid.New()
			if _, err := tx.Exec(f.ctx, `INSERT INTO script_work_documents(id,device_id,issued_at,expires_at,signed_at,signing_key_epoch,device_key_sha256,content_digest,payload_digest,left_out,superseded_at)
				VALUES($1,$2,$3,$4,$3,1,$5,$5,$5,ARRAY[]::uuid[],$3)`,
				docID, sample.deviceID, now, now.Add(time.Hour), bytes.Repeat([]byte{0x04}, 32)); err != nil {
				return err
			}
			if _, err := tx.Exec(f.ctx, `INSERT INTO script_work_entries(document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,once,not_after)
				VALUES($1,$2,$3,1,'library','run-now','root',true,$4)`,
				docID, entryID, approved, now.Add(time.Hour)); err != nil {
				return err
			}
			if _, err := tx.Exec(f.ctx, `INSERT INTO script_work_runs(run_id,device_id,document_id,entry_id,script_id,script_revision,purpose,trigger_kind,run_as,spent,outcome,exit_code,started_at,finished_at,may_still_be_running,stdout_text,stdout_truncated,stderr_text,stderr_truncated,record,record_digest,received_at)
				VALUES($1,$2,$3,$4,$5,1,'library','run-now','root',true,'exited',$6,$7,$8,false,$9,false,'',false,'{}'::bytea,$10,$8)`,
				uuid.New(), sample.deviceID, docID, entryID, approved, sample.exitCode, now, now.Add(120*time.Millisecond), sample.stdout, bytes.Repeat([]byte{0x03}, 32)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed runs: %v", err)
	}

	// AC1: Library > Scripts list returns only the lab-approved script with scoped counts.
	listResp := f.call(officeOp, http.MethodGet, scriptRoleLibrary, nil)
	if listResp.Code != http.StatusOK {
		t.Fatalf("office operator GET /scripts = %d: %s", listResp.Code, listResp.Body)
	}
	var listPayload struct {
		Items []managedscript.Summary `json:"items"`
	}
	if err := json.Unmarshal(listResp.Body.Bytes(), &listPayload); err != nil {
		t.Fatal(err)
	}
	if len(listPayload.Items) != 1 {
		t.Fatalf("office operator list count = %d (%+v), want 1 (only %s)", len(listPayload.Items), listPayload.Items, approved)
	}
	gotSummary := listPayload.Items[0]
	if gotSummary.ID != approved || !gotSummary.LatestRevisionApproved || gotSummary.Assignments != 0 || gotSummary.Runs != 1 || gotSummary.FailedRuns != 0 {
		t.Fatalf("scoped summary = %+v, want approved=%s assignments=0 runs=1 failedRuns=0", gotSummary, approved)
	}
	for _, secret := range []string{"Secret Lab Group", "SECRET-LAB-SCRIPT-BODY", "LAB-ONLY-SECRET-OUTPUT", "Unapproved Draft", "One-off Admin Script", "Package Step Script"} {
		if strings.Contains(listResp.Body.String(), secret) {
			t.Fatalf("list response leaked %q: %s", secret, listResp.Body)
		}
	}

	// AC1: Detail omits unrelated assignments, lab group name, older revisions and body.
	detailResp := f.call(officeOp, http.MethodGet, approvedPath, nil)
	if detailResp.Code != http.StatusOK {
		t.Fatalf("office operator GET /scripts/{approved} = %d: %s", detailResp.Code, detailResp.Body)
	}
	var gotDetail managedscript.Script
	if err := json.Unmarshal(detailResp.Body.Bytes(), &gotDetail); err != nil {
		t.Fatal(err)
	}
	if !gotDetail.LatestRevisionApproved || gotDetail.Assignments != 0 || len(gotDetail.AssignmentList) != 0 || len(gotDetail.PreviousAssignments) != 0 || gotDetail.Runs != 1 || gotDetail.FailedRuns != 0 {
		t.Fatalf("scoped detail summary/assignments = %+v", gotDetail)
	}
	if len(gotDetail.Revisions) != 1 || gotDetail.Revisions[0].Revision != 1 || gotDetail.Revisions[0].Body != "" {
		t.Fatalf("scoped detail revisions = %+v, want only rev 1 without body", gotDetail.Revisions)
	}
	for _, secret := range []string{"Secret Lab Group", labGroup, "SECRET-LAB-SCRIPT-BODY", "LAB-ONLY-SECRET-OUTPUT"} {
		if strings.Contains(detailResp.Body.String(), secret) {
			t.Fatalf("detail response leaked %q: %s", secret, detailResp.Body)
		}
	}

	// AC1: Script runs history shows only officeMac's run and omits labMac's output.
	runsResp := f.call(officeOp, http.MethodGet, approvedPath+"/runs", nil)
	if runsResp.Code != http.StatusOK {
		t.Fatalf("office operator GET /scripts/{approved}/runs = %d: %s", runsResp.Code, runsResp.Body)
	}
	if !strings.Contains(runsResp.Body.String(), "OFFICE-VISIBLE-OUTPUT") {
		t.Fatalf("scoped runs missing office output: %s", runsResp.Body)
	}
	for _, secret := range []string{"LAB-ONLY-SECRET-OUTPUT", "Lab Mac", labMac} {
		if strings.Contains(runsResp.Body.String(), secret) {
			t.Fatalf("scoped runs leaked %q: %s", secret, runsResp.Body)
		}
	}

	// AC1: Direct links to drafts, one-off, package-step and out-of-scope devices return 404.
	for _, hiddenPath := range []string{
		scriptRoleLibrary + "/" + draft,
		scriptRoleLibrary + "/" + draft + "/runs",
		scriptRoleLibrary + "/" + oneOff,
		scriptRoleLibrary + "/" + oneOff + "/runs",
		scriptRoleLibrary + "/" + pkgStep,
		scriptRoleLibrary + "/" + pkgStep + "/runs",
		"/api/v1/devices/" + labMac + "/script-runs",
	} {
		f.want(http.StatusNotFound, officeOp, http.MethodGet, hiddenPath, nil)
	}

	// AC2: Office Operator requests Run now on officeMac outside the lab.
	runResp := f.call(officeOp, http.MethodPost, approvedPath+"/runs", scriptRoleRun(1, officeMac))
	if runResp.Code != http.StatusCreated {
		t.Fatalf("office operator POST Run now on officeMac = %d: %s", runResp.Code, runResp.Body)
	}
	var queued struct {
		Requests []managedscript.RunRequest `json:"requests"`
	}
	if err := json.Unmarshal(runResp.Body.Bytes(), &queued); err != nil || len(queued.Requests) != 1 {
		t.Fatalf("decode Run now response: %v (%s)", err, runResp.Body)
	}
	requestID := queued.Requests[0].ID

	// AC4: Verify linked queue audit evidence records both the lab approval
	// basis and the office Operator's assignment/target without bodies, values or output.
	var auditTarget, auditAssignment, auditApproval, auditReason, auditRaw string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT data->>'target', data->>'assignment', data->>'approval', data->>'reason', data::text
		FROM audit_events
		WHERE event_type='access.delivery.decision' AND subject_id=$1 AND actor_user_id=$2
		ORDER BY occurred_at, id LIMIT 1`, requestID, officeOp.session.UserID).Scan(
		&auditTarget, &auditAssignment, &auditApproval, &auditReason, &auditRaw); err != nil {
		t.Fatalf("query queue access.delivery.decision audit: %v", err)
	}
	if auditTarget != officeMac || auditAssignment != officeOp.session.UserID || auditApproval != labApprovalID.String() || auditReason != "allowed" {
		t.Fatalf("queue audit = target:%s assignment:%s approval:%s reason:%s, want target:%s assignment:%s approval:%s reason:allowed",
			auditTarget, auditAssignment, auditApproval, auditReason, officeMac, officeOp.session.UserID, labApprovalID)
	}
	var runReqAuditRaw string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT data::text FROM audit_events
		WHERE event_type='managed-script.run-requested' AND subject_id=$1 AND actor_user_id=$2
		ORDER BY occurred_at DESC, id DESC LIMIT 1`, approved, officeOp.session.UserID).Scan(&runReqAuditRaw); err != nil {
		t.Fatalf("query managed-script.run-requested audit: %v", err)
	}
	for _, secret := range []string{"SECRET-LAB-SCRIPT-BODY", "SECRET-PARAM-VALUE", "OFFICE-VISIBLE-OUTPUT", "LAB-ONLY-SECRET-OUTPUT"} {
		if strings.Contains(auditRaw, secret) || strings.Contains(runReqAuditRaw, secret) {
			t.Fatalf("queue audit leaked %q: decision=%s runRequested=%s", secret, auditRaw, runReqAuditRaw)
		}
	}

	payload, _ := work.work(t, work.other)
	entry := workEntry(t, payload, requestID)
	if entry.ScriptID != approved || entry.Revision != 1 || entry.Trigger != managedscript.TriggerRunNow || entry.Body != secretDraft.Body {
		t.Fatalf("office Mac received the wrong revision or trigger for %s", requestID)
	}

	// AC2: Refuse unapproved, one-off, package-step, out-of-reach, mixed batch,
	// superseded and archived without side effects.
	refused := func(status int, target string, body any) {
		t.Helper()
		before := f.state()
		f.want(status, officeOp, http.MethodPost, target, body)
		if f.state() != before {
			t.Fatalf("refused POST %s left a side effect", target)
		}
	}
	refused(http.StatusForbidden, scriptRoleLibrary+"/"+draft+"/runs", scriptRoleRun(1, officeMac))
	refused(http.StatusForbidden, scriptRoleLibrary+"/"+oneOff+"/runs", scriptRoleRun(1, officeMac))
	refused(http.StatusForbidden, scriptRoleLibrary+"/"+pkgStep+"/runs", scriptRoleRun(1, officeMac))
	refused(http.StatusForbidden, approvedPath+"/runs", scriptRoleRun(1, labMac))
	refused(http.StatusForbidden, approvedPath+"/runs", scriptRoleRun(1, officeMac, labMac))

	// Superseded revision: Owner publishes rev 2 and approves rev 2 in lab.
	f.want(http.StatusCreated, owner, http.MethodPost, approvedPath+"/revisions", scriptRoleDraft())
	refused(http.StatusBadRequest, approvedPath+"/runs", scriptRoleRun(1, officeMac))
	refused(http.StatusForbidden, approvedPath+"/runs", scriptRoleRun(2, officeMac))
	f.want(http.StatusOK, owner, http.MethodPut, approvedPath+"/assignments", scriptRoleApproval(labGroup, 2))
	refused(http.StatusBadRequest, approvedPath+"/runs", scriptRoleRun(1, officeMac))

	// Archived script: refused with 404 on detail, list omits it, Run now refused without side effects.
	f.want(http.StatusNoContent, owner, http.MethodPost, approvedPath+"/archive", map[string]any{})
	f.want(http.StatusNotFound, officeOp, http.MethodGet, approvedPath, nil)
	refused(http.StatusNotFound, approvedPath+"/runs", scriptRoleRun(2, officeMac))
	deviceHistory := f.call(officeOp, http.MethodGet, "/api/v1/devices/"+officeMac+"/script-runs", nil)
	if deviceHistory.Code != http.StatusOK || strings.Contains(deviceHistory.Body.String(), approved) || strings.Contains(deviceHistory.Body.String(), "OFFICE-VISIBLE-OUTPUT") {
		t.Fatalf("scoped device history after archive = %d: %s", deviceHistory.Code, deviceHistory.Body)
	}
}

// Issue #84 AC1 and AC2: custom roles delegate scripts.run (including inside a
// device-group limit) and fleet-wide scripts.manage without elevating any holder
// to Owner or Admin.
func TestManagedScriptCustomRolesOverHTTP(t *testing.T) {
	t.Parallel()
	f := startScriptRoleFixture(t)
	owner := f.person(authz.Owner)
	inside, outside := f.device(owner, "Custom inside"), f.device(owner, "Custom outside")
	group := f.group(owner, "Custom script group", inside)
	customPerson := func(name string, scopedGroup string, caps ...authz.Capability) scriptCaller {
		t.Helper()
		roleID, userID, sid := uuid.New(), uuid.New(), uuid.New()
		caller := scriptCaller{
			name:    name,
			session: auth.Session{ID: sid.String(), UserID: userID.String(), Scope: authz.GeneralSession},
			token:   make([]byte, 32),
			csrf:    make([]byte, 32),
		}
		_, _ = rand.Read(caller.token)
		_, _ = rand.Read(caller.csrf)
		tokenDigest, csrfDigest := profileRemovalHTTPDigest("brewmdm.session-token/v1", caller.token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", caller.csrf)
		if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
			if _, err := tx.Exec(f.ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, roleID, name+"-"+roleID.String()[:8], owner.session.UserID); err != nil {
				return err
			}
			for _, cap := range caps {
				if _, err := tx.Exec(f.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, string(cap)); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(f.ctx, `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id) INSERT INTO access_assignments(user_id,limited,role,custom_role_id) SELECT id,false,$2,$3 FROM person`, userID, string(authz.Custom), roleID); err != nil {
				return err
			}
			if scopedGroup != "" {
				if _, err := tx.Exec(f.ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, userID, owner.session.UserID); err != nil {
					return err
				}
				if _, err := tx.Exec(f.ctx, `INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, userID, scopedGroup); err != nil {
					return err
				}
			}
			var now time.Time
			if err := tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				return err
			}
			_, err := tx.Exec(f.ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$6,$7)`, sid, userID, tokenDigest[:], csrfDigest[:], now, now.Add(time.Hour), now.Add(2*time.Hour))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		testdb.SignIn(f.ctx, t, f.harness.MigrationPool(), sid)
		return caller
	}

	scriptManager := customPerson("custom script manager", "", authz.FleetRead, authz.ScriptsRun, authz.ScriptsManage)
	scopedScriptManager := customPerson("scoped script manager", group, authz.FleetRead, authz.ScriptsRun, authz.ScriptsManage)
	scopedRunner := customPerson("scoped script runner", group, authz.FleetRead, authz.ScriptsRun)

	// Fleet-wide script manager creates, revises and approves scripts.
	created := f.want(http.StatusCreated, scriptManager, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Delegated")).ID
	path := scriptRoleLibrary + "/" + created
	f.want(http.StatusCreated, scriptManager, http.MethodPost, path+"/revisions", scriptRoleDraft())
	f.want(http.StatusOK, scriptManager, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 2))
	f.want(http.StatusCreated, scriptManager, http.MethodPost, path+"/runs", scriptRoleRun(2, inside))

	// A group-limited custom role holding scripts.manage cannot manage scripts
	// fleet-wide, while still running approved scripts on covered devices.
	f.want(http.StatusForbidden, scopedScriptManager, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Scoped denied"))
	f.want(http.StatusForbidden, scopedScriptManager, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 2))
	f.want(http.StatusCreated, scopedScriptManager, http.MethodPost, path+"/runs", scriptRoleRun(2, inside))
	f.want(http.StatusForbidden, scopedScriptManager, http.MethodPost, path+"/runs", scriptRoleRun(2, outside))

	// A group-limited custom runner runs approved content on covered devices,
	// cannot author or approve scripts, and loses access when the device moves out.
	f.want(http.StatusForbidden, scopedRunner, http.MethodPost, scriptRoleLibrary, scriptRoleCreate("Runner denied"))
	f.want(http.StatusForbidden, scopedRunner, http.MethodPut, path+"/assignments", scriptRoleApproval(group, 2))
	f.want(http.StatusCreated, scopedRunner, http.MethodPost, path+"/runs", scriptRoleRun(2, inside))
	f.want(http.StatusForbidden, scopedRunner, http.MethodPost, path+"/runs", scriptRoleRun(2, outside))

	if err := pgx.BeginFunc(f.ctx, f.harness.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,previous_revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,2,1,'Custom script group',$2,$3,clock_timestamp())`, group, bytes.Repeat([]byte{2}, 32), owner.session.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(f.ctx, `UPDATE device_groups SET current_revision=2,updated_at=clock_timestamp() WHERE id=$1`, group); err != nil {
			return err
		}
		_, err := tx.Exec(f.ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, group)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.want(http.StatusForbidden, scopedRunner, http.MethodPost, path+"/runs", scriptRoleRun(2, inside))
	f.want(http.StatusNotFound, scopedRunner, http.MethodGet, "/api/v1/devices/"+inside+"/script-runs", nil)
}
