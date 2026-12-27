package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Explicit assignment, the admission policy and the startup-bound sign-in
// admission (#1667 AC1). Every sign-in runs the real start and callback routes
// of the startup-bound composition against the fake identity provider.

type ownerSession struct {
	session authpkg.Session
	token   []byte
	csrf    []byte
}

// seedSession inserts an active user of the given role with a live general
// session, signed in through the provider, whose proof is fresh (elevated) or
// a day old.
func (h *emergencyHarness) seedSession(role string, elevated bool) ownerSession {
	h.t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := h.db.AdminPool().Exec(h.ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		h.t.Fatal(err)
	}
	tokenSeed, csrfSeed := sha256.Sum256([]byte("token:"+sessionID)), sha256.Sum256([]byte("csrf:"+sessionID))
	token, csrf := tokenSeed[:], csrfSeed[:]
	tokenDigest := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), token...))
	csrfDigest := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
	fresh := "clock_timestamp()"
	if !elevated {
		fresh = "clock_timestamp() - interval '1 day'"
	}
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, `+fresh+`, clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '2 hours')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		h.t.Fatal(err)
	}
	testdb.SignIn(h.ctx, h.t, h.db.AdminPool(), sessionID)
	return ownerSession{session: authpkg.Session{ID: sessionID, UserID: userID, Scope: authpkg.GeneralSession}, token: token, csrf: csrf}
}

type admissionHarness struct {
	*emergencyHarness
	owner     ownerSession
	access    *access.Service
	admission *PostgresAdmission
}

func newAdmissionHarness(t *testing.T) *admissionHarness {
	t.Helper()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	return &admissionHarness{
		emergencyHarness: h, owner: h.seedSession("owner", true),
		access:    access.NewService(h.db.ApplicationPool(), audit.NewPostgresAppender()),
		admission: NewPostgresAdmission(h.db.ApplicationPool(), audit.NewPostgresAppender()),
	}
}

func (h *admissionHarness) preassign(subject string, role authz.Role) access.PreassignResult {
	h.t.Helper()
	got, err := h.access.Preassign(h.ctx, h.owner.session, access.PreassignRequest{Subject: subject, Role: role, Scope: access.Scope{Kind: "fleet"}})
	if err != nil {
		h.t.Fatalf("preassign %q: %v", subject, err)
	}
	return got
}

func (h *admissionHarness) setJIT(enabled bool) {
	h.t.Helper()
	var revision int64
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT revision FROM oidc_admission_policy`).Scan(&revision); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.admission.Set(h.ctx, h.owner.session, AdmissionUpdate{JITEnabled: enabled, ExpectedRevision: revision, ProviderAssignmentRestricted: enabled}); err != nil {
		h.t.Fatalf("set JIT %t: %v", enabled, err)
	}
}

func (h *admissionHarness) refused(name, subject string) {
	h.t.Helper()
	recorder := h.signIn(emergencyClaims(subject, nil))
	if recorder.Code != http.StatusUnauthorized || sessionCookie(recorder) != "" {
		h.t.Fatalf("%s: callback = %d with session %t, want 401 and no session", name, recorder.Code, sessionCookie(recorder) != "")
	}
}

func (h *admissionHarness) admitted(name, subject string) {
	h.t.Helper()
	recorder := h.signIn(emergencyClaims(subject, nil))
	if recorder.Code != http.StatusSeeOther || sessionCookie(recorder) == "" {
		h.t.Fatalf("%s: callback = %d with session %t, want a session", name, recorder.Code, sessionCookie(recorder) != "")
	}
}

func (h *admissionHarness) userFor(subject string) (id uuid.UUID, role, source string) {
	h.t.Helper()
	var roleValue, sourceValue *string
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT u.id, a.role, a.role_source FROM users u LEFT JOIN access_assignments a ON a.user_id=u.id JOIN oidc_identities i ON i.user_id = u.id WHERE i.subject = $1`, subject).Scan(&id, &roleValue, &sourceValue); err != nil {
		h.t.Fatalf("user for %q: %v", subject, err)
	}
	if roleValue != nil {
		role = *roleValue
	}
	if sourceValue != nil {
		source = *sourceValue
	}
	return id, role, source
}

func TestAssignedSubjectSignsInAndAnUnassignedOneGetsNothingWithJITOff(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	var jit bool
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT jit_enabled FROM oidc_admission_policy`).Scan(&jit); err != nil || jit {
		t.Fatalf("default admission policy: jit_enabled = %t, %v; want off", jit, err)
	}
	users, identities := h.count(`SELECT count(*) FROM users`), h.count(`SELECT count(*) FROM oidc_identities`)

	// JIT off by default: an unassigned subject gets no session, no user and no identity.
	h.refused("unassigned subject, JIT off", "stranger")
	if h.count(`SELECT count(*) FROM users`) != users || h.count(`SELECT count(*) FROM oidc_identities`) != identities {
		t.Fatal("an unassigned subject was provisioned with JIT off")
	}

	// A preassigned subject: no session until it signs in, then exactly its binding gets one.
	assigned := h.preassign("assigned-subject", authz.Operator)
	assignedID := uuid.MustParse(assigned.UserID)
	if h.liveSessions(assignedID) != 0 {
		t.Fatal("assignment itself minted a session")
	}
	h.admitted("preassigned subject", "assigned-subject")
	if id, role, source := h.userFor("assigned-subject"); id != assignedID || role != string(authz.Operator) || source != "local" {
		t.Fatalf("after sign-in: user %s role %q source %q, want the preassigned operator with local provenance", id, role, source)
	}
	if h.liveSessions(assignedID) != 1 || h.count(`SELECT count(*) FROM users`) != users+1 {
		t.Fatal("the first sign-in did not attach to the existing binding")
	}

	// Provenance is recorded prospectively: a user that predates it keeps NULL.
	legacy := h.ordinaryUser("legacy-subject", string(authz.Auditor))
	h.admitted("legacy subject", "legacy-subject")
	if id, _, source := h.userFor("legacy-subject"); id != legacy || source != "" {
		t.Fatalf("legacy user %s provenance %q, want NULL left alone", id, source)
	}
}

func TestJITAdmitsOnlyAnAuditorAndNeverRecreatesADisabledOrRemovedBinding(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	h.setJIT(true)

	h.admitted("unknown subject, JIT on", "newcomer")
	id, role, source := h.userFor("newcomer")
	if role != string(authz.Auditor) || source != "jit" {
		t.Fatalf("JIT user role %q source %q, want an Auditor admitted by JIT", role, source)
	}
	if h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND a.custom_role_id IS NULL AND NOT a.limited AND u.state='active'`, id) != 1 || h.liveSessions(id) != 1 {
		t.Fatal("JIT admission is not one active Auditor with one session")
	}
	h.admitted("the same subject again", "newcomer")
	if h.count(`SELECT count(*) FROM oidc_identities WHERE subject = 'newcomer'`) != 1 || h.liveSessions(id) != 2 {
		t.Fatal("a repeat sign-in created a second actor")
	}

	// A disabled identity binding stays denied: not recreated, not reinstated.
	disabledIdentity := h.preassign("disabled-binding", authz.Operator)
	if _, err := h.db.AdminPool().Exec(h.ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE user_id = $1`, disabledIdentity.UserID); err != nil {
		t.Fatal(err)
	}
	// A disabled user stays denied too.
	disabledUser := h.preassign("disabled-user", authz.Operator)
	if err := h.access.ChangeLifecycle(h.ctx, h.owner.session, disabledUser.UserID, "disable"); err != nil {
		t.Fatal(err)
	}
	// A removed user is a tombstone: JIT never reinstates or recreates it.
	removedUser := h.preassign("removed-user", authz.Operator)
	if err := h.access.ChangeLifecycle(h.ctx, h.owner.session, removedUser.UserID, "remove"); err != nil {
		t.Fatal(err)
	}
	users, identities := h.count(`SELECT count(*) FROM users`), h.count(`SELECT count(*) FROM oidc_identities`)
	for _, subject := range []string{"disabled-binding", "disabled-user", "removed-user"} {
		h.refused(subject+" with JIT on", subject)
	}
	if h.count(`SELECT count(*) FROM users`) != users || h.count(`SELECT count(*) FROM oidc_identities`) != identities {
		t.Fatal("a denied binding was recreated")
	}
	if h.count(`SELECT count(*) FROM oidc_identities WHERE subject = 'disabled-binding' AND state = 'disabled'`) != 1 ||
		h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'disabled' AND removed_at IS NOT NULL`, removedUser.UserID) != 1 ||
		h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'disabled' AND removed_at IS NULL`, disabledUser.UserID) != 1 {
		t.Fatal("a refused sign-in changed a disabled or removed binding")
	}

	// Turning JIT off again closes the door for the next stranger.
	h.setJIT(false)
	h.refused("unknown subject after JIT is switched off", "second-newcomer")
	if h.count(`SELECT count(*) FROM oidc_identities WHERE subject = 'second-newcomer'`) != 0 {
		t.Fatal("a refused stranger was provisioned")
	}
}

func TestEmergencyOwnerIsRecordedAsEmergencyProvenance(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	if recorder := h.signIn(emergencyClaims(emergencyTestSubject, true)); recorder.Code != http.StatusSeeOther {
		t.Fatalf("emergency sign-in = %d", recorder.Code)
	}
	if h.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role_source='emergency' AND NOT limited`, h.protectedOwner()) != 1 {
		t.Fatal("the protected Owner does not record emergency provenance")
	}
}

type admissionRequest struct {
	method, body string
	session      *ownerSession
	origin       string
}

func (h *admissionHarness) admissionRoutes() chi.Router {
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPRoutesConfig{
		Sessions: authpkg.NewStore(h.db.ApplicationPool()), Configuration: unavailableOIDCRoutesMarker,
		Authentication: h.factory, Admission: h.admission, ExpectedOrigin: emergencyTestOrigin,
	}); err != nil {
		h.t.Fatalf("mount admission routes: %v", err)
	}
	return router
}

func (h *admissionHarness) callAdmission(router chi.Router, call admissionRequest) *httptest.ResponseRecorder {
	h.t.Helper()
	var body io.Reader
	if call.body != "" {
		body = strings.NewReader(call.body)
	}
	request := httptest.NewRequest(call.method, emergencyTestOrigin+"/api/v1/oidc/admission", body)
	origin := call.origin
	if origin == "" {
		origin = emergencyTestOrigin
	}
	request.Header.Set("Origin", origin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if call.method == http.MethodPut {
		request.Header.Set("Content-Type", "application/json")
	}
	if call.session != nil {
		csrf := base64.RawURLEncoding.EncodeToString(call.session.csrf)
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(call.session.token), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Path: "/", Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- double-submit CSRF cookie must remain browser-readable.
		request.Header.Set("X-CSRF-Token", csrf)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder
}

func TestAdmissionRoutesRequireAnElevatedOwnerOrAdminAndARevision(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	router := h.admissionRoutes()
	owner, operator := h.owner, h.seedSession("operator", true)
	aged := h.seedSession("owner", false)
	put := func(session *ownerSession, body string) *httptest.ResponseRecorder {
		return h.callAdmission(router, admissionRequest{method: http.MethodPut, body: body, session: session})
	}
	const enable = `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":true}`
	policy := func() (bool, int64) {
		var jit bool
		var revision int64
		if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT jit_enabled, revision FROM oidc_admission_policy`).Scan(&jit, &revision); err != nil {
			t.Fatal(err)
		}
		return jit, revision
	}
	unchanged := func(name string) {
		t.Helper()
		if jit, revision := policy(); jit || revision != 1 || h.auditCount("oidc.admission.changed") != 0 {
			t.Fatalf("%s changed the policy (jit %t, revision %d) or audited it", name, jit, revision)
		}
	}

	if recorder := h.callAdmission(router, admissionRequest{method: http.MethodGet}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous GET = %d", recorder.Code)
	}
	read := h.callAdmission(router, admissionRequest{method: http.MethodGet, session: &owner})
	if read.Code != http.StatusOK || strings.TrimSpace(read.Body.String()) != `{"jitEnabled":false,"revision":1}` {
		t.Fatalf("GET = %d %q", read.Code, read.Body.String())
	}
	admin := h.seedSession("admin", true)
	if recorder := h.callAdmission(router, admissionRequest{method: http.MethodGet, session: &admin}); recorder.Code != http.StatusOK {
		t.Fatalf("an access.read holder reads the policy: %d", recorder.Code)
	}
	if recorder := h.callAdmission(router, admissionRequest{method: http.MethodGet, session: &operator}); recorder.Code != http.StatusForbidden {
		t.Fatalf("a session without access.read reads the policy: %d", recorder.Code)
	}
	for _, delegated := range []authpkg.Session{
		{ID: admin.session.ID, UserID: admin.session.UserID, Scope: authpkg.GeneralSession, AgentGrant: &authpkg.AgentGrant{}},
		{ID: admin.session.ID, UserID: admin.session.UserID, Scope: authpkg.GeneralSession, ReadGrant: &authpkg.ReadGrant{}},
	} {
		if _, err := h.admission.Set(h.ctx, delegated, AdmissionUpdate{ExpectedRevision: 1}); !errors.Is(err, ErrHTTPForbidden) {
			t.Fatalf("delegated admission change: %v", err)
		}
		unchanged("delegated admission change")
	}
	agedAdmin := h.seedSession("admin", false)
	if recorder := h.callAdmission(router, admissionRequest{method: http.MethodPut, body: enable, session: &agedAdmin}); recorder.Code != http.StatusForbidden {
		t.Fatalf("Admin without fresh confirmation changes the policy: %d", recorder.Code)
	}

	for name, call := range map[string]admissionRequest{
		"anonymous":        {method: http.MethodPut, body: enable},
		"operator":         {method: http.MethodPut, body: enable, session: &operator},
		"aged proof":       {method: http.MethodPut, body: enable, session: &aged},
		"foreign origin":   {method: http.MethodPut, body: enable, session: &owner, origin: "https://elsewhere.example.test"},
		"no confirmation":  {method: http.MethodPut, body: `{"jitEnabled":true,"expectedRevision":1,"providerAssignmentRestricted":false}`, session: &owner},
		"missing field":    {method: http.MethodPut, body: `{"jitEnabled":true,"expectedRevision":1}`, session: &owner},
		"unknown field":    {method: http.MethodPut, body: `{"jitEnabled":false,"expectedRevision":1,"providerAssignmentRestricted":false,"extra":1}`, session: &owner},
		"zero revision":    {method: http.MethodPut, body: `{"jitEnabled":false,"expectedRevision":0,"providerAssignmentRestricted":false}`, session: &owner},
		"stale revision":   {method: http.MethodPut, body: `{"jitEnabled":true,"expectedRevision":7,"providerAssignmentRestricted":true}`, session: &owner},
		"trailing content": {method: http.MethodPut, body: enable + `{}`, session: &owner},
	} {
		recorder := h.callAdmission(router, call)
		want := map[string]int{"anonymous": 401, "operator": 403, "aged proof": 403, "foreign origin": 400, "no confirmation": 400, "missing field": 400, "unknown field": 400, "zero revision": 400, "stale revision": 409, "trailing content": 400}[name]
		if recorder.Code != want {
			t.Errorf("%s: PUT = %d %q, want %d", name, recorder.Code, recorder.Body.String(), want)
		}
		unchanged(name)
	}

	done := put(&owner, enable)
	if done.Code != http.StatusOK || strings.TrimSpace(done.Body.String()) != `{"jitEnabled":true,"revision":2}` {
		t.Fatalf("enable = %d %q", done.Code, done.Body.String())
	}
	if h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.admission.changed' AND actor_user_id = $1 AND subject_id = $1 AND data = '{"jitEnabled":true,"revision":2}'::jsonb`, owner.session.UserID) != 1 ||
		h.count(`SELECT count(*) FROM oidc_admission_policy WHERE jit_enabled AND provider_assignment_restricted AND revision = 2 AND updated_by_user_id = $1 AND updated_by_session_id = $2`, owner.session.UserID, owner.session.ID) != 1 {
		t.Fatal("the enabled policy is not recorded with its actor, session and audit fact")
	}
	// The same expected revision cannot be replayed.
	if replay := put(&owner, enable); replay.Code != http.StatusConflict {
		t.Fatalf("replayed PUT = %d, want 409", replay.Code)
	}
	off := put(&admin, `{"jitEnabled":false,"expectedRevision":2,"providerAssignmentRestricted":false}`)
	if off.Code != http.StatusOK || strings.TrimSpace(off.Body.String()) != `{"jitEnabled":false,"revision":3}` {
		t.Fatalf("disable = %d %q", off.Code, off.Body.String())
	}
	if h.count(`SELECT count(*) FROM oidc_admission_policy WHERE NOT jit_enabled AND revision=3 AND updated_by_user_id=$1 AND updated_by_session_id=$2`, admin.session.UserID, admin.session.ID) != 1 ||
		h.count(`SELECT count(*) FROM audit_events WHERE event_type='oidc.admission.changed' AND actor_user_id=$1 AND data='{"jitEnabled":false,"revision":3}'::jsonb`, admin.session.UserID) != 1 {
		t.Fatal("Admin admission change lost its actor, session or audit fact")
	}
}

// The write decides on the authority the actor still has once it holds the
// policy. A check made only before that wait would be stale.
func TestAdmissionSetRechecksAuthorityAfterThePolicyWait(t *testing.T) {
	h := newAdmissionHarness(t)
	for _, tc := range []struct {
		name     string
		expected int64
		mutation string
	}{
		{"proof lost", 1, `UPDATE sessions SET fresh_at='2000-01-01' WHERE id=$1`},
		{"session expired", 1, `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`},
		{"session revoked", 1, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`},
		{"role lost before the stale revision is reported", 2, `UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT user_id FROM sessions WHERE id=$1)`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(h.ctx, 45*time.Second)
			defer cancel()
			actor := h.seedSession("owner", true)
			witness, err := h.db.AdminPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = witness.Rollback(context.WithoutCancel(ctx)) }()
			if _, err := witness.Exec(ctx, `SELECT revision FROM oidc_admission_policy WHERE singleton FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := h.admission.Set(ctx, actor.session, AdmissionUpdate{JITEnabled: true, ExpectedRevision: tc.expected, ProviderAssignmentRestricted: true})
				done <- err
			}()
			for waiting := false; !waiting; {
				if err := h.db.AdminPool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname = current_database() AND $1 = ANY(pg_blocking_pids(pid)))`, witness.Conn().PgConn().PID()).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					t.Fatalf("Set() finished before it waited for the policy: %v", err)
				case <-time.After(10 * time.Millisecond):
				}
			}
			if _, err := witness.Exec(ctx, tc.mutation, actor.session.ID); err != nil {
				t.Fatal(err)
			}
			if err := witness.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, ErrHTTPForbidden) {
				t.Fatalf("Set() after the wait = %v, want forbidden", err)
			}
			if h.count(`SELECT count(*) FROM oidc_admission_policy WHERE NOT jit_enabled AND revision = 1`) != 1 || h.auditCount("oidc.admission.changed") != 0 {
				t.Fatal("a refused write changed or audited the policy")
			}
		})
	}
}
