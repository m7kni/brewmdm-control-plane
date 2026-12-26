package oidc

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func (h *admissionHarness) requirePresetUse(user any, source string, role authz.Role) {
	h.t.Helper()
	if h.count(`SELECT count(*) FROM audit_events f
 JOIN audit_events a ON a.id::text=f.data->>'assignmentEventId' AND a.subject_id=f.subject_id
 JOIN oidc_identities i ON i.user_id=f.subject_id
 WHERE f.subject_id=$1 AND f.event_type='oidc.role-first-used' AND f.actor_user_id=f.subject_id
 AND f.data=jsonb_build_object('assignmentEventId',a.id,'identityId',i.id)
 AND a.event_type='user.role-assigned' AND a.data=jsonb_build_object('source',$2::text,'connectionId',i.connection_id,'identityId',i.id,'preset',$3::text)
 AND a.actor_user_id IS NOT DISTINCT FROM CASE WHEN $2='directory' THEN NULL ELSE $4::uuid END`, user, source, role, h.owner.session.UserID) != 1 || h.count(`SELECT count(*) FROM audit_events WHERE event_type='oidc.role-first-used' AND subject_id=$1`, user) != 1 {
		h.t.Fatalf("want exactly one first use of the %s assignment", source)
	}
}

func TestRoleFirstUseConcurrentCallbacks(t *testing.T) {
	t.Parallel()
	h := newDirectoryHarness(t)
	const subject = "concurrent-assignment"
	assigned := h.preassign(subject, authz.Operator)
	h.preassign(subject, authz.Operator)
	first, second := h.beginSignIn(subject), h.beginSignIn(subject)
	hold := h.hold(func(tx pgx.Tx) error {
		_, err := tx.Exec(h.ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, assigned.UserID)
		return err
	})
	results := make(chan bool, 2)
	for _, callback := range []func() *httptest.ResponseRecorder{first, second} {
		go func() {
			response := callback()
			results <- response.Code == http.StatusSeeOther && sessionCookie(response) != ""
		}()
	}
	h.waitBlocked(2)
	h.release(hold)
	a, b := <-results, <-results
	if !a || !b || h.liveSessions(uuid.MustParse(assigned.UserID)) != 2 {
		t.Fatal("both independent callbacks should sign in")
	}
	h.requirePresetUse(assigned.UserID, "explicit", authz.Operator)
	if h.count(`SELECT count(*) FROM audit_events WHERE event_type='user.role-assigned' AND subject_id=$1`, assigned.UserID) != 1 {
		t.Fatal("retry rotated the assignment")
	}
}

func TestRoleFirstUseAllDirectoryAssignments(t *testing.T) {
	t.Parallel()
	h := newDirectoryHarness(t)
	h.setJIT(true)
	const subject = "two-directory-roles"
	person := h.provision(subject)
	id, _, _ := h.userFor(subject)
	h.members("operators", person.ID)
	h.members("auditors", person.ID)
	h.admitted("both directory roles", subject)
	h.admitted("repeat sign-in", subject)
	if h.count(`SELECT count(DISTINCT a.data->>'preset') FROM audit_events f JOIN audit_events a ON f.data->>'assignmentEventId'=a.id::text
 WHERE f.subject_id=$1 AND f.event_type='oidc.role-first-used' AND a.data->>'source'='directory' AND a.data->>'preset' IN ('operator','auditor')`, id) != 2 || h.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='oidc.role-first-used'`, id) != 2 || h.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND current_role_event_id IS NULL`, id) != 2 {
		t.Fatal("each independent grant must be consumed exactly once")
	}
	h.members("operators")
	h.admitted("surviving assignment", subject)
	h.members("auditors")
	h.refused("last assignment lost with JIT enabled", subject)
	if h.liveSessions(id) != 0 || h.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1`, id) != 0 {
		t.Fatal("withdrawal left authority or revived a JIT role")
	}
}

func TestRoleFirstUseReplacementAndWithdrawal(t *testing.T) {
	t.Parallel()
	h := newDirectoryHarness(t)
	const subject = "edited-assignment"
	assigned := h.preassign(subject, authz.Operator)
	finish := h.beginSignIn(subject)
	if err := changePreset(h.ctx, h.db.ApplicationPool(), h.access, h.owner.session, assigned.UserID, authz.Auditor); err != nil {
		t.Fatal(err)
	}
	if response := finish(); response.Code != http.StatusSeeOther || sessionCookie(response) == "" {
		t.Fatal("current role did not sign in")
	}
	h.requirePresetUse(assigned.UserID, "edit", authz.Auditor)
	const managed = "mapped-assignment"
	directory := h.provision(managed)
	id, _, _ := h.userFor(managed)
	h.members("operators", directory.ID)
	finish = h.beginSignIn(managed)
	h.members("operators")
	if response := finish(); response.Code != http.StatusUnauthorized || sessionCookie(response) != "" || h.liveSessions(id) != 0 {
		t.Fatal("withdrawn mapping admitted a session")
	}
	if h.count(`SELECT count(*) FROM users WHERE id=$1 AND NOT EXISTS(SELECT FROM access_assignments WHERE user_id=$1)`, id) != 1 {
		t.Fatal("withdrawal retained an assignment")
	}
	h.members("auditors", directory.ID)
	h.admitted("new mapping", managed)
	h.members("auditors", directory.ID)
	h.admitted("same mapping", managed)
	h.requirePresetUse(id, "directory", authz.Auditor)
}

type failFirstUseAudit struct {
	audit.Appender
	staged bool
}

func (a *failFirstUseAudit) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if err := a.Appender.Append(ctx, tx, entry); err != nil {
		return err
	}
	if err := tx.(pgx.Tx).QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit_events WHERE event_type='oidc.role-first-used')`).Scan(&a.staged); err != nil {
		return err
	}
	if a.staged {
		return errors.New("refuse staged use")
	}
	return nil
}

func TestRoleFirstUseAuditRollback(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	const subject = "audit-rollback"
	assigned := h.preassign(subject, authz.Operator)
	failure := &failFirstUseAudit{Appender: h.factory.auditor}
	h.factory.auditor = failure
	h.refused("failed first-use audit", subject)
	if !failure.staged || h.liveSessions(uuid.MustParse(assigned.UserID)) != 0 || h.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type IN ('user.authenticated','oidc.role-first-used')`, assigned.UserID) != 0 {
		t.Fatal("first use and session did not roll back together")
	}
	h.factory.auditor = failure.Appender
	h.admitted("retry", subject)
	h.requirePresetUse(assigned.UserID, "explicit", authz.Operator)
}

func TestRoleFirstUseConflictingSelector(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	const subject = "already-bound"
	assigned := h.preassign(subject, authz.Operator)
	// A pending selector cannot stand in for a verified subject binding, even
	// on the same connection with the right recipient and preset.
	var pending uuid.UUID
	if err := h.db.AdminPool().QueryRow(h.ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 SELECT 'user.role-assigned',$2,user_id,clock_timestamp(),jsonb_build_object('pendingUserId',user_id,'connectionId',connection_id,'source','explicit','preset',$3::text)
 FROM oidc_identities WHERE user_id=$1 RETURNING id`, assigned.UserID, h.owner.session.UserID, authz.Operator).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.AdminPool().Exec(h.ctx, `UPDATE access_assignments SET current_role_event_id=$2 WHERE user_id=$1`, assigned.UserID, pending); err != nil {
		t.Fatal(err)
	}
	h.refused("conflicting selector", subject)
	if h.liveSessions(uuid.MustParse(assigned.UserID)) != 0 {
		t.Fatal("conflicting evidence admitted a session")
	}
}

func TestRoleFirstUseRetention(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	legacy := h.ordinaryUser("historical-assignment", string(authz.Operator))
	h.admitted("unknown history", "historical-assignment")
	if h.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type IN ('user.role-assigned','oidc.role-first-used')`, legacy) != 0 {
		t.Fatal("invented historical evidence")
	}
	const subject = "expired-assignment"
	assigned := h.preassign(subject, authz.Operator)
	tag, err := h.db.AdminPool().Exec(h.ctx, `DELETE FROM audit_events WHERE event_type='user.role-assigned' AND subject_id=$1`, assigned.UserID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("expire assignment: %v, %v", tag, err)
	}
	h.preassign(subject, authz.Operator)
	h.admitted("retained role", subject)
	if h.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type IN ('user.role-assigned','oidc.role-first-used')`, assigned.UserID) != 0 {
		t.Fatal("recreated expired evidence")
	}
}

func (h *admissionHarness) firstUseCustomRole(t *testing.T) uuid.UUID {
	t.Helper()
	role := uuid.New()
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO custom_roles (id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES ($1,'Reader',1,$2,clock_timestamp(),$2,clock_timestamp())`, role, h.owner.session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES ($1,$2)`, role, authz.FleetRead); err != nil {
		t.Fatal(err)
	}
	return role
}

func TestRoleFirstUseOrdersConcurrentAssignerEdit(t *testing.T) {
	t.Parallel()
	h := newDirectoryHarness(t)
	const subject = "custom-before-edit"
	assigned, err := h.access.Preassign(h.ctx, h.owner.session, access.PreassignRequest{Subject: subject, CustomRoleID: h.firstUseCustomRole(t).String(), Scope: access.Scope{Kind: "fleet"}})
	if err != nil {
		t.Fatal(err)
	}
	finish := h.beginSignIn(subject)
	// Stop the real edit after it takes the Owner invariant but before it can
	// lock the assigner. The callback must wait without owning the recipient.
	holder := h.hold(func(tx pgx.Tx) error {
		_, err := tx.Exec(h.ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, h.owner.session.UserID)
		return err
	})
	edited := make(chan error, 1)
	go func() {
		edited <- changePreset(h.ctx, h.db.ApplicationPool(), h.access, h.owner.session, assigned.UserID, authz.Operator)
	}()
	h.waitBlocked(1)
	signedIn := make(chan *httptest.ResponseRecorder, 1)
	go func() { signedIn <- finish() }()
	h.waitBlocked(2)
	// Probe before releasing the barrier, rather than depending on which
	// transaction PostgreSQL chooses to abort if the order is inverted.
	var recipient uuid.UUID
	probe := holder.QueryRow(h.ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE SKIP LOCKED`, assigned.UserID).Scan(&recipient)
	h.release(holder)
	editErr, response := <-edited, <-signedIn
	if errors.Is(probe, pgx.ErrNoRows) {
		t.Fatal("first-use callback locked the recipient ahead of the waiting assigner edit")
	}
	if probe != nil || recipient.String() != assigned.UserID {
		t.Fatalf("probe recipient: %v, %v", recipient, probe)
	}
	if editErr != nil || response.Code != http.StatusSeeOther || sessionCookie(response) == "" || h.liveSessions(recipient) != 1 {
		t.Fatalf("edit = %v, callback = %d, want committed edit then one session", editErr, response.Code)
	}
	h.requirePresetUse(assigned.UserID, "edit", authz.Operator)
}

func TestRoleFirstUseCustomGrant(t *testing.T) {
	t.Parallel()
	h := newAdmissionHarness(t)
	role := h.firstUseCustomRole(t)
	admin := h.seedSession(string(authz.Admin), true)
	assign := func(subject string) string {
		got, err := h.access.Preassign(h.ctx, admin.session, access.PreassignRequest{Subject: subject, CustomRoleID: role.String(), Scope: access.Scope{Kind: "fleet"}})
		if err != nil {
			t.Fatal(err)
		}
		return got.UserID
	}
	used := assign("used-custom")
	pending := assign("pending-custom")
	h.admitted("custom role", "used-custom")
	if h.count(`SELECT count(*) FROM audit_events a JOIN audit_events f ON f.data->>'assignmentEventId'=a.id::text WHERE a.subject_id=$1 AND a.actor_user_id=$2 AND a.data->>'customRoleId'=$3 AND a.data->>'source'='explicit' AND f.event_type='oidc.role-first-used'`, used, admin.session.UserID, role.String()) != 1 {
		t.Fatal("missing current custom role assignment")
	}
	if err := h.access.ChangeLifecycle(h.ctx, h.owner.session, admin.session.UserID, "disable"); err != nil {
		t.Fatal(err)
	}
	h.refused("stale custom preassignment", "pending-custom")
	if h.liveSessions(uuid.MustParse(pending)) != 0 {
		t.Fatal("stale custom grant issued a session")
	}
	h.admitted("completed assignment does not depend on the assigner", "used-custom")
}
