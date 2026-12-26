package retentionpolicy

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPersistenceRejectsSilentShorteningAndRecordsOwnerAuditedChange(t *testing.T) {
	harness := startRetention(t)
	ctx := context.Background()
	owner := seedOwner(ctx, t, harness)
	ownerID := uuid.MustParse(owner.UserID)
	service := NewService(harness.ApplicationPool())

	current, err := service.Current(ctx)
	if err != nil {
		t.Fatalf("Current() error = %v", err)
	}
	if current.Revision != 1 || current.Item(AuditEvents).RetentionDays == nil || *current.Item(AuditEvents).RetentionDays != 365 {
		t.Fatalf("initial policy = %#v", current)
	}

	view, err := service.CurrentForOwner(ctx, owner)
	if err != nil || !view.WriteAvailable || view.Policy.Revision != current.Revision {
		t.Fatalf("fresh native Owner read = revision %d, writeAvailable %t, %v", view.Policy.Revision, view.WriteAvailable, err)
	}

	request, err := NewUpdateRequest(owner.UserID, owner.ID, current.Revision, "retention-test-shortening", "Reduce raw evidence after governance review", false, map[Class]*uint64{RawInventoryEvidence: days(7)})
	if err != nil {
		t.Fatalf("NewUpdateRequest() error = %v", err)
	}
	if _, err := service.Update(ctx, request); !errors.Is(err, ErrShorteningConfirmationRequired) {
		t.Fatalf("unconfirmed shortening error = %v", err)
	}
	unchanged, _ := service.Current(ctx)
	if unchanged.Revision != current.Revision || *unchanged.Item(RawInventoryEvidence).RetentionDays != 30 {
		t.Fatalf("unconfirmed shortening mutated policy: %#v", unchanged)
	}

	request, err = NewUpdateRequest(owner.UserID, owner.ID, current.Revision, "retention-test-shortening-confirmed", "Reduce raw evidence after governance review", true, map[Class]*uint64{RawInventoryEvidence: days(7), AuditEvents: days(730)})
	if err != nil {
		t.Fatalf("confirmed NewUpdateRequest() error = %v", err)
	}
	updated, err := service.Update(ctx, request)
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if updated.Revision != 2 || *updated.Item(RawInventoryEvidence).RetentionDays != 7 || *updated.Item(AuditEvents).RetentionDays != 730 {
		t.Fatalf("updated policy = %#v", updated)
	}

	var changes, globalAudits int
	var actor uuid.UUID
	var shortened bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT 1, actor_owner_user_id, shortening_confirmed FROM retention_policy_change_events WHERE revision=2`).Scan(&changes, &actor, &shortened); err != nil {
		t.Fatalf("read change audit: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='retention.policy.changed' AND actor_user_id=$1 AND data->>'revision'='2'`, ownerID).Scan(&globalAudits); err != nil {
		t.Fatalf("read global audit: %v", err)
	}
	if changes != 1 || globalAudits != 1 || actor != ownerID || !shortened {
		t.Fatalf("audits = changes:%d global:%d actor:%s shortened:%t", changes, globalAudits, actor, shortened)
	}

	runID := uuid.New()
	if _, err := harness.MigrationPool().Exec(ctx, `INSERT INTO maintenance_domain_runs(run_id,domain,scheduled_at) VALUES($1,'retention',clock_timestamp())`, runID); err != nil {
		t.Fatalf("seed maintenance run: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return service.BindRun(ctx, tx, runID.String()) }); err != nil {
		t.Fatalf("BindRun() error = %v", err)
	}
	bound, err := service.RunPolicy(ctx, runID.String())
	if err != nil || bound.Revision != updated.Revision {
		t.Fatalf("RunPolicy() = %#v, %v", bound, err)
	}
	// A malformed pre-existing binding must not become authority on re-claim.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE retention_policy_run_snapshots SET revision=revision+1 WHERE run_id=$1`, runID); err != nil {
		t.Fatalf("corrupt binding revision: %v", err)
	}
	if _, err := service.RunPolicy(ctx, runID.String()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("mismatched binding RunPolicy() error = %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return service.BindRun(ctx, tx, runID.String()) }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("mismatched binding BindRun() error = %v", err)
	}
}

func TestPersistenceEnforcesAuditFloorUnknownClassesAndPerClassCutoffs(t *testing.T) {
	harness := startRetention(t)
	ctx := context.Background()
	owner := seedOwner(ctx, t, harness)
	service := NewService(harness.ApplicationPool())
	current, _ := service.Current(ctx)

	for _, changes := range []map[Class]*uint64{
		{AuditEvents: days(364)},
		{Class("unknown"): days(30)},
	} {
		if _, err := NewUpdateRequest(owner.UserID, owner.ID, current.Revision, "retention-test-invalid", "governance review", true, changes); !errors.Is(err, ErrInvalidPolicy) {
			t.Fatalf("NewUpdateRequest(%v) error = %v", changes, err)
		}
	}

	request, _ := NewUpdateRequest(owner.UserID, owner.ID, current.Revision, "retention-test-cutoffs", "Set explicit evidence and audit windows", true, map[Class]*uint64{RawInventoryEvidence: days(14), AuditEvents: days(730)})
	if _, err := service.Update(ctx, request); err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	now := time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC)
	for class, want := range map[Class]time.Time{
		RawInventoryEvidence: now.Add(-14 * 24 * time.Hour),
		AuditEvents:          now.Add(-730 * 24 * time.Hour),
	} {
		cutoff, bounded, err := service.Cutoff(ctx, class, now)
		if err != nil || !bounded || !cutoff.Equal(want) {
			t.Fatalf("Cutoff(%q) = %v, %t, %v; want %v", class, cutoff, bounded, err, want)
		}
	}
	if _, bounded, err := service.Cutoff(ctx, NormalizedInventoryHistory, now); err != nil || bounded {
		t.Fatalf("unbounded history cutoff = bounded:%t err:%v", bounded, err)
	}
	if _, _, err := service.Cutoff(ctx, Class("unknown"), now); !errors.Is(err, ErrUnknownClass) {
		t.Fatalf("unknown cutoff error = %v", err)
	}
}

// Both retention writes share one rule: governance.mutate on a session signed in
// through the provider.
func TestAdminWithFreshGovernanceMutateUpdatesRetentionPolicy(t *testing.T) {
	harness := startRetention(t)
	ctx := context.Background()
	admin := seedActor(ctx, t, harness, "admin", true)
	adminID := uuid.MustParse(admin.UserID)
	service := NewService(harness.ApplicationPool())

	view, err := service.CurrentForOwner(ctx, admin)
	if err != nil || !view.WriteAvailable || view.Policy.Revision != 1 {
		t.Fatalf("fresh Admin read = revision %d, writeAvailable %t, %v", view.Policy.Revision, view.WriteAvailable, err)
	}

	request, err := NewUpdateRequest(admin.UserID, admin.ID, 1, "retention-test-admin", "Lengthen raw evidence for governance", false, map[Class]*uint64{RawInventoryEvidence: days(60)})
	if err != nil {
		t.Fatalf("NewUpdateRequest() error = %v", err)
	}
	updated, err := service.Update(ctx, request)
	if err != nil {
		t.Fatalf("Update() as fresh Admin error = %v", err)
	}
	if updated.Revision != 2 || *updated.Item(RawInventoryEvidence).RetentionDays != 60 {
		t.Fatalf("updated policy = %#v", updated)
	}
	var actor uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT actor_owner_user_id FROM retention_policy_change_events WHERE revision=2`).Scan(&actor); err != nil {
		t.Fatalf("read change event: %v", err)
	}
	var audits int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='retention.policy.changed' AND actor_user_id=$1 AND data->>'revision'='2'`, adminID).Scan(&audits); err != nil {
		t.Fatalf("read audit: %v", err)
	}
	if actor != adminID || audits != 1 {
		t.Fatalf("recorded actor = %s, audits = %d, want Admin %s once", actor, audits, adminID)
	}
}

// Owner decision P4 (#1550): retention writes are routine, so an Admin whose
// sign-in proof is stale is offered the write and makes it. (Until P4 this
// actor was the "stale admin" refusal case below.)
func TestRetentionPolicyWriteAcceptsAStaleSignInProof(t *testing.T) {
	harness := startRetention(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool())
	actor := seedActor(ctx, t, harness, "admin", false)
	view, err := service.CurrentForOwner(ctx, actor)
	if err != nil || !view.WriteAvailable || view.Policy.Revision != 1 {
		t.Fatalf("stale admin read = revision %d, writeAvailable %t, %v; want offered", view.Policy.Revision, view.WriteAvailable, err)
	}
	request, err := NewUpdateRequest(actor.UserID, actor.ID, 1, "retention-stale-"+actor.ID, "Lengthen raw evidence for governance", false, map[Class]*uint64{RawInventoryEvidence: days(60)})
	if err != nil {
		t.Fatalf("NewUpdateRequest() error = %v", err)
	}
	signal := auth.WithStepUpSignal(ctx)
	updated, err := service.Update(signal, request)
	if err != nil || updated.Revision != 2 || auth.StepUpRequired(signal) {
		t.Fatalf("stale admin Update() = revision %d, %v, marked=%t; want routine success", updated.Revision, err, auth.StepUpRequired(signal))
	}
}

func TestRetentionPolicyWriteRefusesActorsOutsideTheSharedRule(t *testing.T) {
	harness := startRetention(t)
	ctx := context.Background()
	service := NewService(harness.ApplicationPool())
	for name, actor := range map[string]auth.Session{
		"operator":                  seedActor(ctx, t, harness, "operator", true),
		"auditor":                   seedActor(ctx, t, harness, "auditor", true),
		"owner who never signed in": seedSession(ctx, t, harness, "owner", true),
	} {
		t.Run(name, func(t *testing.T) {
			view, err := service.CurrentForOwner(ctx, actor)
			if name != "auditor" {
				if !errors.Is(err, ErrForbidden) || view.WriteAvailable {
					t.Fatalf("read = writeAvailable %t, %v; want forbidden", view.WriteAvailable, err)
				}
			} else if err != nil || view.WriteAvailable || view.Policy.Revision != 1 {
				t.Fatalf("read = revision %d, writeAvailable %t, %v; want read-only", view.Policy.Revision, view.WriteAvailable, err)
			}
			request, err := NewUpdateRequest(actor.UserID, actor.ID, 1, "retention-refusal-"+actor.ID, "Lengthen raw evidence for governance", false, map[Class]*uint64{RawInventoryEvidence: days(60)})
			if err != nil {
				t.Fatalf("NewUpdateRequest() error = %v", err)
			}
			if _, err := service.Update(ctx, request); !errors.Is(err, ErrForbidden) {
				t.Fatalf("Update() error = %v, want ErrForbidden", err)
			}
			current, err := service.Current(ctx)
			if err != nil || current.Revision != 1 {
				t.Fatalf("refused write changed policy: revision %d, err %v", current.Revision, err)
			}
		})
	}
}

func startRetention(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	return seedActor(ctx, t, harness, "owner", true)
}

// seedActor creates a user signed in through the provider. A session that is
// not fresh carries a proof two hours old.
func seedActor(ctx context.Context, t *testing.T, harness *testdb.Harness, role string, fresh bool) auth.Session {
	t.Helper()
	session := seedSession(ctx, t, harness, role, fresh)
	testdb.SignIn(ctx, t, harness.ApplicationPool(), session.ID)
	return session
}

// seedSession creates a user and a session row. Without a sign-in it carries no
// authority.
func seedSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string, fresh bool) auth.Session {
	t.Helper()
	userID, sessionID := uuid.New(), uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed %s: %v", role, err)
	}
	freshAt := "clock_timestamp()"
	if !fresh {
		freshAt = "clock_timestamp() - interval '2 hours'"
	}
	token, csrf := sha256.Sum256([]byte("retention-token-"+sessionID.String())), sha256.Sum256([]byte("retention-csrf-"+sessionID.String()))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,`+freshAt+`,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatalf("seed %s session: %v", role, err)
	}
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}
