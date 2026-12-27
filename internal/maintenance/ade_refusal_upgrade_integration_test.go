package maintenance

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// preADERetentionRunner reproduces the execution-class selection of a binary
// built before the ADE refusal class existed: that binary never ran, and so
// never receipted, an ade-minimum-refusals child.
type preADERetentionRunner struct{ *retention.Service }

func (runner preADERetentionRunner) Run(ctx context.Context, input retention.RunInput) (retention.Result, error) {
	if input.Class == retention.ADEMinimumRefusals {
		return retention.Result{}, nil
	}
	return runner.Service.Run(ctx, input)
}

// sourceBeforeStep returns the exact recorded prior-schema snapshot of the
// named migration step, so a database can be created at that real revision.
func sourceBeforeStep(t *testing.T, id string) appschema.Source {
	t.Helper()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index := -1
	for i, step := range current.Steps {
		if step.ID == id {
			index = i
			break
		}
	}
	if index < 1 {
		t.Fatalf("migration step %s is not in the chain", id)
	}
	compressed, err := migrations.Files.ReadFile("snapshots/" + current.Steps[index].FromDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, err := io.ReadAll(reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := reader.Close(); err != nil {
		t.Fatal(err)
	}
	prior := appschema.Source{SQL: priorSQL, Digest: sha256.Sum256(priorSQL), Steps: current.Steps[:index]}
	if prior.HexDigest() != current.Steps[index].FromDigest {
		t.Fatal("prior snapshot content digest mismatch")
	}
	return prior
}

// preADEDatabase is a populated database whose retention parent was completed
// by a binary that could not select the ADE refusal class.
type preADEDatabase struct {
	h              *testdb.Harness
	owner          auth.Session
	configured     *retentionpolicy.Service
	runtimePolicy  *retention.RuntimePolicyService
	service        *retention.Service
	revised        retentionpolicy.Policy
	priorAuditDays *uint64
	legacy         *Scheduler
	parent         uuid.UUID
}

// newPreADEDatabase starts on the predecessor when supplied, or on a fresh
// current schema. It completes a configured parent without an ADE child.
func newPreADEDatabase(ctx context.Context, t *testing.T, prior *appschema.Source) preADEDatabase {
	t.Helper()
	db := preADEDatabase{h: testdb.StartEmpty(t)}
	db.configured = retentionpolicy.NewService(db.h.ApplicationPool())
	if prior == nil {
		applyMaintenanceSchema(ctx, t, db.h)
		db.owner = seedRetentionPolicyOwner(ctx, t, db.h)
		initial, err := db.configured.Current(ctx)
		if err != nil {
			t.Fatal(err)
		}
		week := uint64(7)
		request, err := retentionpolicy.NewUpdateRequest(db.owner.UserID, db.owner.ID, initial.Revision, "pre-ade-policy-revision", "Select retention windows for the pre-ADE parent", false, map[retentionpolicy.Class]*uint64{retentionpolicy.TransientAuthDeviceState: &week})
		if err != nil {
			t.Fatal(err)
		}
		if db.revised, err = db.configured.Update(ctx, request); err != nil {
			t.Fatalf("revise stated policy: %v", err)
		}
	} else {
		if err := appschema.Apply(ctx, db.h.MigrationPool(), *prior); err != nil {
			t.Fatalf("apply actual 057 schema: %v", err)
		}
		seedPreADEPolicy(ctx, t, &db)
	}
	var err error
	db.runtimePolicy = retention.NewRuntimePolicyService(db.h.ApplicationPool(), nil)
	if err := db.runtimePolicy.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	db.service = retention.NewService(db.h.ApplicationPool(), audit.NewRetentionMaintenanceAppender())
	legacy := RetentionClassesTask{TaskDomain: DomainRetention, Service: preADERetentionRunner{db.service}, PolicySource: db.runtimePolicy, ConfiguredPolicy: db.configured}
	if db.legacy, err = NewScheduler(db.h.ApplicationPool(), time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{legacy}); err != nil {
		t.Fatal(err)
	}
	if ran, err := db.legacy.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("pre-ADE parent ran=%v err=%v", ran, err)
	}
	if err := db.h.ApplicationPool().QueryRow(ctx, `SELECT run_id FROM retention_policy_run_snapshots`).Scan(&db.parent); err != nil {
		t.Fatalf("pre-ADE parent snapshot: %v", err)
	}
	var receipts int
	if err := db.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM retention_maintenance_receipts`).Scan(&receipts); err != nil || receipts == 0 {
		t.Fatalf("pre-ADE parent left no receipts: count=%d err=%v", receipts, err)
	}
	return db
}

// seedPreADEPolicy models an Owner's saved change on schema 057. The current
// authoriser cannot run there, but the current scheduler can bind and run this
// policy on the unchanged historical schema.
func seedPreADEPolicy(ctx context.Context, t *testing.T, db *preADEDatabase) {
	t.Helper()
	owner := uuid.New()
	const reason = "Select retention windows for the pre-ADE parent"
	if err := store.WithTx(ctx, db.h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO users (id, role, state) VALUES ($1,'owner','active')`, owner); err != nil {
			return err
		}
		initial, err := retentionpolicy.CurrentInTransaction(ctx, tx)
		if err != nil {
			return err
		}
		db.priorAuditDays = initial.Item(retentionpolicy.AuditEvents).RetentionDays
		if db.priorAuditDays == nil {
			t.Fatal("expected a bounded predecessor audit policy to restore after the upgrade")
		}
		// Step 057 does not grant the audit sweep access to notification data.
		// A supported unbounded policy avoids that sweep, not extra grants.
		if _, err := tx.Exec(ctx, `UPDATE retention_class_policies SET retention_days=CASE WHEN retention_class='audit-events' THEN NULL ELSE 7 END,
			revision=$2, updated_by_owner_user_id=$1, updated_at=transaction_timestamp()
			WHERE retention_class IN ('audit-events','transient-auth-device-state')`, owner, initial.Revision+1); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE retention_policy_state SET revision=$2,updated_by_owner_user_id=$1,updated_at=transaction_timestamp() WHERE singleton`, owner, initial.Revision+1); err != nil {
			return err
		}
		db.revised, err = retentionpolicy.CurrentInTransaction(ctx, tx)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `WITH change AS (
			INSERT INTO retention_policy_change_events (revision,actor_owner_user_id,idempotency_digest,request_fingerprint,previous_policy,effective_policy,shortening_confirmed,reason,occurred_at)
			VALUES ($2,$1,sha256('pre-ade fixture key'),sha256('pre-ade fixture request'),$3,$4,false,$5,transaction_timestamp())
			RETURNING revision, occurred_at
		) INSERT INTO audit_events (event_type,actor_user_id,occurred_at,data)
		SELECT 'retention.policy.changed',$1,occurred_at,jsonb_build_object('revision',revision) FROM change`, owner, db.revised.Revision, initial, db.revised, reason)
		return err
	}); err != nil {
		t.Fatalf("seed predecessor retention policy: %v", err)
	}
	db.owner.UserID = owner.String()
}

// walkedPreADEDatabase completes the parent at the actual 057 schema and then
// performs the real upgrade through 058, 059 and 060 to the current schema.
func walkedPreADEDatabase(ctx context.Context, t *testing.T) preADEDatabase {
	t.Helper()
	prior := sourceBeforeStep(t, "058")
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	db := newPreADEDatabase(ctx, t, &prior)
	if err := appschema.Apply(ctx, db.h.MigrationPool(), current); err != nil {
		t.Fatalf("walk forward to current schema: %v", err)
	}
	db.owner = seedRetentionPolicyOwnerSession(ctx, t, db.h, uuid.MustParse(db.owner.UserID))
	return db
}

// dueNow makes the disposable scheduler's next parent due without moving it
// earlier than the previous parent, so health selects the new one.
func (db preADEDatabase) dueNow(ctx context.Context, t *testing.T) {
	t.Helper()
	if _, err := db.h.AdminPool().Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at=clock_timestamp(),overdue_at=clock_timestamp()+interval '1 hour' WHERE domain='retention'`); err != nil {
		t.Fatal(err)
	}
}

// requireHealthFailure asserts that health fails closed for the named check.
func (db preADEDatabase) requireHealthFailure(ctx context.Context, t *testing.T, check string) {
	t.Helper()
	var logs bytes.Buffer
	service := NewHealthServiceWithLogger(db.h.ApplicationPool(), slog.New(slog.NewJSONHandler(&logs, nil)))
	if _, err := service.Read(ctx, db.owner.UserID, db.owner.ID); err == nil {
		t.Fatalf("health succeeded, want fail-closed check %q", check)
	}
	var checks []string
	decoder := json.NewDecoder(&logs)
	for decoder.More() {
		var entry struct {
			Check string `json:"maintenance.check"`
		}
		if err := decoder.Decode(&entry); err != nil {
			t.Fatalf("decode health log: %v", err)
		}
		checks = append(checks, entry.Check)
	}
	if !slices.Contains(checks, check) {
		t.Fatalf("health failure checks=%v, want %q", checks, check)
	}
}

// An existing database whose latest completed retention parent was executed
// before the ADE refusal class existed walks forward through 058/059 and must
// still project maintenance health. Parents bound after the class exists keep
// the complete requirement, including the ADE refusal child receipt.
func TestHealthAcceptsPreADERetentionParentAfterWalkingForward(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := walkedPreADEDatabase(ctx, t)
	view, err := NewHealthService(db.h.ApplicationPool()).Read(ctx, db.owner.UserID, db.owner.ID)
	if err != nil {
		t.Fatalf("health after walking a pre-ADE retention parent forward: %v", err)
	}
	if got := retentionHealthDomain(t, view); got.ReceiptState != "recorded" {
		t.Fatalf("retention receipt state=%q, want recorded", got.ReceiptState)
	}

	// Restore the bounded audit selection for runs against the current schema.
	// This leaves the historical parent's immutable policy snapshot intact.
	request, err := retentionpolicy.NewUpdateRequest(db.owner.UserID, db.owner.ID, db.revised.Revision, "post-ade-audit-policy", "Restore the bounded audit window after upgrade", true, map[retentionpolicy.Class]*uint64{retentionpolicy.AuditEvents: db.priorAuditDays})
	if err != nil {
		t.Fatal(err)
	}
	if db.revised, err = db.configured.Update(ctx, request); err != nil {
		t.Fatalf("restore bounded audit policy: %v", err)
	}

	// After the class exists, a completed parent missing its ADE refusal child
	// still fails closed: the historical allowance is not a weaker check.
	db.dueNow(ctx, t)
	if ran, err := db.legacy.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("post-ADE parent without ADE child ran=%v err=%v", ran, err)
	}
	db.requireHealthFailure(ctx, t, "configured-retention-receipts-missing-class")

	// A complete current-binary parent restores health with the ADE child bound
	// to the revised stated policy.
	full := RetentionClassesTask{TaskDomain: DomainRetention, Service: db.service, PolicySource: db.runtimePolicy, ConfiguredPolicy: db.configured}
	scheduler, err := NewScheduler(db.h.ApplicationPool(), time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{full})
	if err != nil {
		t.Fatal(err)
	}
	db.dueNow(ctx, t)
	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("current parent ran=%v err=%v", ran, err)
	}
	var adeReceipts int
	if err := db.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM retention_maintenance_receipts WHERE retention_class='ade-minimum-refusals' AND policy_authority_revision=$1`, db.revised.Revision).Scan(&adeReceipts); err != nil || adeReceipts != 1 {
		t.Fatalf("current parent ADE receipts=%d err=%v", adeReceipts, err)
	}
	if _, err := NewHealthService(db.h.ApplicationPool()).Read(ctx, db.owner.UserID, db.owner.ID); err != nil {
		t.Fatalf("health after a complete current parent: %v", err)
	}
}

// On a fresh database the class boundary is the fragment's build time, so
// every parent is bound after it and must receipt the ADE refusal class.
func TestHealthRequiresADEReceiptOnFreshDatabase(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := newPreADEDatabase(ctx, t, nil)
	db.requireHealthFailure(ctx, t, "configured-retention-receipts-missing-class")
}

// An exempt pre-059 parent need not carry an ADE refusal child, but one it does
// carry (a pre-059 parent resumed by the current binary) is fully validated.
func TestHealthValidatesPresentADEReceiptOfExemptParent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	db := walkedPreADEDatabase(ctx, t)
	policy, err := db.configured.RunPolicy(ctx, db.parent.String())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := policy.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	authority, err := retention.NewRevisionedPolicyAuthority(policy.Revision, retention.ADEMinimumRefusals, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	child := uuid.NewSHA1(db.parent, []byte(retention.ADEMinimumRefusals))
	if _, err := db.service.Run(ctx, retention.RunInput{RunID: child.String(), Class: retention.ADEMinimumRefusals, Policy: snapshot, Authority: authority}); err != nil {
		t.Fatalf("ADE child of exempt parent: %v", err)
	}
	// Place the receipt inside the parent's run window, as a resumed parent's
	// child receipt would be, so only its authority is under test.
	if _, err := db.h.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts r SET completed_at=m.completed_at FROM maintenance_domain_runs m WHERE r.run_id=$1 AND m.run_id=$2`, child, db.parent); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHealthService(db.h.ApplicationPool()).Read(ctx, db.owner.UserID, db.owner.ID); err != nil {
		t.Fatalf("health rejected a valid ADE child of an exempt parent: %v", err)
	}
	if _, err := db.h.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET policy_authority_fingerprint=decode(repeat('00',32),'hex') WHERE run_id=$1`, child); err != nil {
		t.Fatal(err)
	}
	db.requireHealthFailure(ctx, t, "configured-retention-receipt-authority")
}

func retentionHealthDomain(t *testing.T, view HealthView) HealthDomain {
	t.Helper()
	for _, domain := range view.Domains {
		if domain.Domain == string(DomainRetention) {
			return domain
		}
	}
	t.Fatal("retention domain missing from health view")
	return HealthDomain{}
}

// applyMaintenanceSchema applies every db/schema fragment, built without the
// migration ledger, to a Start harness and adds the maintenance receipt probe.
func applyMaintenanceSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	if err := appschema.Apply(ctx, harness.MigrationPool(), maintenanceSchemaSource(t)); err != nil {
		t.Fatalf("apply maintenance schema: %v", err)
	}
	createMaintenanceReceiptProbe(ctx, t, harness)
}
