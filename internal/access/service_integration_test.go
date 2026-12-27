package access

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type nativeNameFailAppender struct{ calls int }

func (a *nativeNameFailAppender) Append(_ context.Context, _ audit.Transaction, _ audit.Entry) error {
	a.calls++
	return errors.New("forced append failure")
}

func nativeNameState(t *testing.T, h *testdb.Harness, id string) string {
	t.Helper()
	var state string
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT jsonb_build_array(display_name,display_name_source,display_name_updated_at,display_name_updated_by_user_id,(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events))::text FROM users WHERE id=$1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}

func nativeNameFixture(t *testing.T) (*testdb.Harness, auth.Session, auth.Session) {
	t.Helper()
	h := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	return h, seedLifecycleSession(ctx, t, h, authz.Owner), seedLifecycleSession(ctx, t, h, authz.Operator)
}

func TestNativeDisplayNameRequiresAuditAppender(t *testing.T) {
	t.Parallel()
	h, owner, target := nativeNameFixture(t)
	name := "Human Name"
	before := nativeNameState(t, h, target.UserID)
	for _, value := range []*string{&name, nil} {
		if err := NewService(h.ApplicationPool(), nil).SetNativeDisplayName(context.Background(), owner, target.UserID, value); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("missing appender: %v", err)
		}
		if got := nativeNameState(t, h, target.UserID); got != before {
			t.Errorf("mutation without appender: %s -> %s", before, got)
		}
	}
}

func TestNativeDisplayNameAppendFailureRollsBack(t *testing.T) {
	t.Parallel()
	h, owner, target := nativeNameFixture(t)
	if _, err := h.ApplicationPool().Exec(context.Background(), `UPDATE users SET display_name='Retained Person',display_name_source='owner-maintained',display_name_updated_at=clock_timestamp(),display_name_updated_by_user_id=$2 WHERE id=$1`, target.UserID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	before := nativeNameState(t, h, target.UserID)
	name := "Changed Person"
	for _, value := range []*string{&name, nil} {
		a := &nativeNameFailAppender{}
		if err := NewService(h.ApplicationPool(), a).SetNativeDisplayName(context.Background(), owner, target.UserID, value); !errors.Is(err, ErrUnavailable) {
			t.Errorf("append failure: %v", err)
		}
		if a.calls != 1 {
			t.Errorf("append calls=%d", a.calls)
		}
		if got := nativeNameState(t, h, target.UserID); got != before {
			t.Errorf("rollback: %s -> %s", before, got)
		}
	}
}

func TestNativeDisplayNameEffectsAndAuditCommitTogether(t *testing.T) {
	t.Parallel()
	h, owner, target := nativeNameFixture(t)
	ctx := context.Background()
	name := "Persisted Human"
	for i, value := range []*string{&name, nil} {
		if err := NewService(h.ApplicationPool(), audit.NewPostgresAppender()).SetNativeDisplayName(ctx, owner, target.UserID, value); err != nil {
			t.Fatal(err)
		}
		var valid bool
		mutation := "set"
		if value == nil {
			mutation = "cleared"
		}
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*)=$4 AND bool_and(actor_user_id=$1 AND subject_id=$2 AND actor_device_id IS NULL AND data=jsonb_build_object('mutation',$3::text)) FROM audit_events WHERE event_type='user.display-name.changed' AND data->>'mutation'=$3`, owner.UserID, target.UserID, mutation, 1).Scan(&valid); err != nil || !valid {
			t.Errorf("event %d valid=%v err=%v", i, valid, err)
		}
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT display_name IS NOT DISTINCT FROM $2::text AND ((display_name IS NULL AND display_name_source IS NULL AND display_name_updated_at IS NULL AND display_name_updated_by_user_id IS NULL) OR (display_name_source='owner-maintained' AND display_name_updated_at IS NOT NULL AND display_name_updated_by_user_id=$3)) FROM users WHERE id=$1`, target.UserID, value, owner.UserID).Scan(&valid); err != nil || !valid {
			t.Errorf("tuple valid=%v err=%v", valid, err)
		}
		var count int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_events o JOIN audit_events a ON o.payload=jsonb_build_object('auditEventId',a.id::text) WHERE a.event_type='user.display-name.changed'`).Scan(&count); err != nil || count != i+1 {
			t.Errorf("ID-only outbox count=%d err=%v", count, err)
		}
	}
}

func TestNativeNameAdministrativeAuthorityAndSCIMExclusion(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	target := seedLifecycleSession(ctx, t, harness, authz.Operator)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	name := "Native Person"
	admin := seedLifecycleSession(ctx, t, harness, authz.Admin)
	for _, id := range []string{admin.UserID, owner.UserID} {
		if err := service.SetNativeDisplayName(ctx, admin, id, &name); !errors.Is(err, ErrForbidden) {
			t.Fatalf("Admin editing self or Owner = %v", err)
		}
	}
	if err := service.SetNativeDisplayName(ctx, admin, target.UserID, &name); err != nil {
		t.Fatal(err)
	}
	if err := service.SetNativeDisplayName(ctx, target, admin.UserID, &name); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator name edit = %v", err)
	}
	if err := service.SetNativeDisplayName(ctx, owner, target.UserID, &name); err != nil {
		t.Fatal(err)
	}
	var persisted, source, actor string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT display_name,display_name_source,display_name_updated_by_user_id::text FROM users WHERE id=$1`, target.UserID).Scan(&persisted, &source, &actor); err != nil || persisted != name || source != "owner-maintained" || actor != owner.UserID {
		t.Fatalf("name=%q source=%q actor=%q err=%v", persisted, source, actor, err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `INSERT INTO scim_identities (id, connection_id, oidc_issuer, oidc_subject, external_id, user_name, user_id, oidc_identity_id, active, created_at, updated_at) SELECT gen_random_uuid(), connection_id, issuer, subject, 'managed-subject', 'managed', user_id, id, true, clock_timestamp(), clock_timestamp() FROM oidc_identities WHERE user_id=$1`, target.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.SetNativeDisplayName(ctx, owner, target.UserID, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("SCIM name edit = %v", err)
	}
}

func TestLifecycleEffectsAndAuditCommitTogether(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	// The role change comes before the identity: with one it also records the
	// assignment, which the provisioning tests cover.
	target := seedLocalSession(ctx, t, harness, authz.Operator)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if err := assignChoice(ctx, t, service, owner, target.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}); err != nil {
		t.Fatalf("change role: %v", err)
	}
	// The identity is the authority that Reinstate requires the user to keep.
	testdb.SeedStartupBoundIdentity(ctx, t, harness.ApplicationPool(), uuid.NewString(), target.UserID)
	if err := service.ChangeLifecycle(ctx, owner, target.UserID, Disable); err != nil {
		t.Fatalf("disable: %v", err)
	}
	var revoked bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM sessions WHERE id=$1`, target.ID).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("target session revoked=%v err=%v", revoked, err)
	}
	if err := service.ChangeLifecycle(ctx, owner, target.UserID, Reinstate); err != nil {
		t.Fatalf("reinstate: %v", err)
	}
	if err := service.ChangeLifecycle(ctx, owner, target.UserID, Remove); err != nil {
		t.Fatalf("remove: %v", err)
	}
	var state, role string
	var removed bool
	var liveSessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT state,coalesce((SELECT role FROM access_assignments WHERE user_id=users.id),''),removed_at IS NOT NULL,(SELECT count(*) FROM sessions WHERE user_id=users.id AND revoked_at IS NULL) FROM users WHERE id=$1`, target.UserID).Scan(&state, &role, &removed, &liveSessions); err != nil || state != "disabled" || role != "" || !removed || liveSessions != 0 {
		t.Fatalf("removed projection state=%q role=%q removed=%t live sessions=%d err=%v", state, role, removed, liveSessions, err)
	}
	rows, err := harness.ApplicationPool().Query(ctx, `SELECT event_type FROM audit_events WHERE subject_id=$1 ORDER BY occurred_at,id`, target.UserID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var value string
		if err := rows.Scan(&value); err != nil {
			t.Fatal(err)
		}
		got = append(got, value)
	}
	want := []string{"user.role.changed", "user.disabled", "user.reinstated", "user.removed"}
	if len(got) != len(want) {
		t.Fatalf("audit events = %#v", got)
	}
	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("audit events = %#v, want %#v", got, want)
		}
	}
}

// Changing a role or disabling a user is a role and credential change, so it
// is step-up (#1550): an Owner whose sign-in proof is an hour old is refused
// as step-up-required and nothing changes; inside the window the same session
// succeeds.
func TestLifecycleMutationNeedsAnInPlaceStepUp(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	target := seedLifecycleSession(ctx, t, harness, authz.Operator)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	for _, action := range []struct {
		action string
		role   authz.Role
	}{{replaceAssignments, authz.Auditor}, {Disable, ""}} {
		signal := auth.WithStepUpSignal(ctx)
		if err := applyTestAction(signal, t, service, owner, target.UserID, action.action, action.role); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(signal) {
			t.Fatalf("stale %s = %v, step-up marked=%t; want a marked refusal", action.action, err, auth.StepUpRequired(signal))
		}
	}
	var role, state string
	var audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=users.id),state,(SELECT count(*) FROM audit_events WHERE subject_id=users.id) FROM users WHERE id=$1`, target.UserID).Scan(&role, &state, &audits); err != nil {
		t.Fatal(err)
	}
	if role != "operator" || state != "active" || audits != 0 {
		t.Fatalf("stale refusals changed role=%q state=%q audits=%d", role, state, audits)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	signal := auth.WithStepUpSignal(ctx)
	if err := assignChoice(signal, t, service, owner, target.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}); err != nil || auth.StepUpRequired(signal) {
		t.Fatalf("in-window role change = %v, marked=%t", err, auth.StepUpRequired(signal))
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT role FROM access_assignments WHERE user_id=$1)`, target.UserID).Scan(&role); err != nil || role != "auditor" {
		t.Fatalf("in-window role change left role=%q err=%v", role, err)
	}
}

func TestLifecycleProtectsSelfAndLastOwner(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if err := service.ChangeLifecycle(ctx, owner, owner.UserID, Disable); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self-disable = %v, want forbidden", err)
	}
	secondOwner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	if err := service.ChangeLifecycle(ctx, owner, secondOwner.UserID, Remove); err != nil {
		t.Fatalf("remove second owner: %v", err)
	}
	third := seedLifecycleSession(ctx, t, harness, authz.Admin)
	if err := service.ChangeLifecycle(ctx, third, owner.UserID, Disable); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin disables owner = %v, want forbidden", err)
	}
	// Preserve the public error contract: subject lookup preceded the old
	// capability/structural ceiling, including for insufficient actor roles.
	operator := seedLifecycleSession(ctx, t, harness, authz.Operator)
	auditor := seedLifecycleSession(ctx, t, harness, authz.Auditor)
	for _, actor := range []auth.Session{owner, third, operator, auditor} {
		if err := service.ChangeLifecycle(ctx, actor, uuid.NewString(), Disable); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("missing subject for actor %s = %v, want invalid input", actor.UserID, err)
		}
	}
}

func TestLifecycleClassifiesActorLookupFailureAsUnavailable(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	target := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.MigrationPool().Exec(ctx, `DROP TABLE sessions CASCADE`); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	err := assignChoice(ctx, t, service, owner, target.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}})
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrForbidden) {
		t.Fatalf("actor lookup database failure = %v, want unavailable only", err)
	}
}

func TestLifecycleClassifiesTransactionFailureAsUnavailable(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	harness.ApplicationPool().Close()
	actorID, sessionID, subjectID := uuid.NewString(), uuid.NewString(), uuid.NewString()
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	err := service.ChangeLifecycle(
		context.Background(),
		auth.Session{ID: sessionID, UserID: actorID, Scope: authz.GeneralSession},
		subjectID,
		Disable,
	)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("transaction infrastructure failure = %v, want unavailable", err)
	}
}

func TestLifecycleClassifiesRoleUpdateFailureAsUnavailable(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	target := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.MigrationPool().Exec(ctx, `
		CREATE FUNCTION reject_user_update() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			RAISE EXCEPTION 'forced user update failure';
		END
		$$;
		CREATE TRIGGER reject_user_update BEFORE UPDATE ON access_assignments
		FOR EACH ROW EXECUTE FUNCTION reject_user_update()
	`); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	err := assignChoice(ctx, t, service, owner, target.UserID, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}})
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrConflict) {
		t.Fatalf("role update database failure = %v, want unavailable only", err)
	}
}

func TestLifecycleClassifiesRetainedAuthorityLookupFailureAsUnavailable(t *testing.T) {
	t.Parallel()
	harness := startAccessLifecycleCompleteSchema(t)
	ctx := context.Background()
	owner := seedLifecycleSession(ctx, t, harness, authz.Owner)
	target := seedLifecycleSession(ctx, t, harness, authz.Operator)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, target.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `DROP TABLE user_email_identities CASCADE`); err != nil {
		t.Fatal(err)
	}
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender())
	err := service.ChangeLifecycle(ctx, owner, target.UserID, Reinstate)
	if !errors.Is(err, ErrUnavailable) || errors.Is(err, ErrConflict) {
		t.Fatalf("retained-authority database failure = %v, want unavailable only", err)
	}
}

// startAccessLifecycleCompleteSchema starts the complete schema: a lifecycle
// change needs assignment provenance and the person tombstone. Every session
// needs the startup binding.
func startAccessLifecycleCompleteSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// seedLifecycleSession seeds a person signed in through the identity provider.
func seedLifecycleSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	session := seedLocalSession(ctx, t, harness, role)
	bindIdentity(ctx, t, harness, session)
	return session
}

// bindIdentity gives a session's user an identity on the active connection and
// binds the session to it, as a sign-in does.
func bindIdentity(ctx context.Context, t *testing.T, harness *testdb.Harness, session auth.Session) {
	t.Helper()
	identityID := uuid.NewString()
	testdb.SeedStartupBoundIdentity(ctx, t, harness.ApplicationPool(), identityID, session.UserID)
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=$2 WHERE id=$1`, session.ID, identityID); err != nil {
		t.Fatal(err)
	}
}

// seedLocalSession seeds a person the identity provider does not know, with a
// session that carries no authority.
func seedLocalSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role authz.Role) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id) INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token:"+sessionID)), sha256.Sum256([]byte("csrf:"+sessionID))
	now := time.Now().UTC()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,$5,$6,$7)`, sessionID, userID, token[:], csrf[:], now, now.Add(time.Hour), now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

// A name typed into the console is refused, never stripped: the owner sees the
// refusal and no state changes. Identity-provider names are stripped in the SCIM
// service instead.
func TestNativeDisplayNameRefusesInvisibleAndBidirectionalCharactersWithoutChangingState(t *testing.T) {
	t.Parallel()
	h, owner, target := nativeNameFixture(t)
	before := nativeNameState(t, h, target.UserID)
	service := NewService(h.ApplicationPool(), audit.NewPostgresAppender())
	for _, test := range []struct{ class, char string }{
		{"line separator", "\u2028"}, {"paragraph separator", "\u2029"},
		{"left-to-right mark", "\u200e"}, {"right-to-left mark", "\u200f"}, {"arabic letter mark", "\u061c"},
		{"zero width space", "\u200b"}, {"zero width non-joiner", "\u200c"}, {"zero width joiner", "\u200d"}, {"word joiner", "\u2060"},
		{"byte order mark", "\ufeff"},
		{"bidi embedding", "\u202a"}, {"bidi override", "\u202e"}, {"bidi isolate", "\u2066"}, {"pop isolate", "\u2069"},
	} {
		for _, name := range []string{"Ada " + test.char + "Example", test.char + "Ada Example", "Ada Example" + test.char} {
			value := name
			if err := service.SetNativeDisplayName(context.Background(), owner, target.UserID, &value); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("%s: SetNativeDisplayName(%q) = %v, want ErrInvalidInput", test.class, name, err)
			}
		}
	}
	if got := nativeNameState(t, h, target.UserID); got != before {
		t.Fatalf("a refused name changed state: %s -> %s", before, got)
	}
}
