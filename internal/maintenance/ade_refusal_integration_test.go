package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func refusalRepository(t *testing.T, h *testdb.Harness) *aderefusal.Repository {
	t.Helper()
	data, err := os.ReadFile("../mdm/machineinfo/machineinfo-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var bound struct {
		OSVersionBytes int `json:"osVersionBytes"`
	}
	if err := json.Unmarshal(data, &bound); err != nil || bound.OSVersionBytes <= 0 {
		t.Fatalf("version authority: %v", err)
	}
	return aderefusal.New(h.ApplicationPool(), bound.OSVersionBytes)
}

func listRefusals(ctx context.Context, r *aderefusal.Repository, h *testdb.Harness) ([]aderefusal.Attempt, error) {
	var result []aderefusal.Attempt
	err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		result, err = r.ListInTransaction(ctx, tx)
		return err
	})
	return result, err
}

func TestADERefusalSlotsReplacementPolicyAndContention(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx := context.Background()
	r := refusalRepository(t, h)
	inputs := []aderefusal.Input{
		{Reason: aderefusal.OSVersionUnavailable, MinimumOS: "27"},
		{Reason: aderefusal.UpdateNotSupported, MinimumOS: "27", ObservedOS: "26.1"},
		{Reason: aderefusal.UpdateDeviceIDUnavailable, MinimumOS: "27", ObservedOS: "26.1"},
		{Reason: aderefusal.CatalogueUnavailable, MinimumOS: "27", ObservedOS: "26.1"},
		{Reason: aderefusal.NoEligibleRelease, MinimumOS: "27", ObservedOS: "26.1", CatalogueSnapshotID: uuid.New()},
		{Reason: aderefusal.SoftwareUpdateRequired, MinimumOS: "27", ObservedOS: "26.1", TargetOS: "27.1", CatalogueSnapshotID: uuid.New()},
	}
	var before, after time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	for _, in := range inputs {
		old, err := r.Record(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		in.MinimumOS = "28"
		if in.ObservedOS != "" {
			in.ObservedOS = "26.2"
		}
		if in.TargetOS != "" {
			in.TargetOS = "28.1"
			in.CatalogueSnapshotID = uuid.New()
		}
		fresh, err := r.Record(ctx, in)
		if err != nil {
			t.Fatal(err)
		}
		if fresh.AttemptID == old.AttemptID || fresh.MinimumOS != "28" || (fresh.ObservedOS != nil && *fresh.ObservedOS != "26.2") || (fresh.TargetOS != nil && *fresh.TargetOS != "28.1") {
			t.Fatal("replacement retained old payload")
		}
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	attempts, err := listRefusals(ctx, r, h)
	if err != nil || len(attempts) != len(inputs) {
		t.Fatalf("slots=%d err=%v", len(attempts), err)
	}
	for _, a := range attempts {
		if a.ReceivedAt.Before(before) || a.ReceivedAt.After(after) {
			t.Fatal("received-at is not database time")
		}
	}
	var columns []string
	rows, err := h.AdminPool().Query(ctx, `SELECT column_name FROM information_schema.columns WHERE table_name='mdm_ade_minimum_refusal_slots' ORDER BY ordinal_position`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, s)
	}
	rows.Close()
	if strings.Join(columns, ",") != "reason,attempt_id,received_at,minimum_os,observed_os,target_os,catalogue_snapshot_id" {
		t.Fatalf("unexpected retained fields: %v", columns)
	}
	for _, invalid := range []aderefusal.Input{{Reason: "caller-key", MinimumOS: "27"}, {Reason: aderefusal.OSVersionUnavailable, MinimumOS: "027"}, {Reason: aderefusal.OSVersionUnavailable, MinimumOS: "27 "}} {
		if _, err := r.Record(ctx, invalid); !errors.Is(err, aderefusal.ErrInvalid) {
			t.Fatalf("invalid input accepted: %v", err)
		}
	}
	// The SQL boundary must enforce the same versioned byte budget, including
	// for callers that did not enter through the repository.
	data, err := os.ReadFile("../mdm/machineinfo/machineinfo-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var bound struct {
		OSVersionBytes int `json:"osVersionBytes"`
	}
	if err := json.Unmarshal(data, &bound); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_ade_minimum_refusal_slots SET minimum_os=$1 WHERE reason='os-version-unavailable'`, strings.Repeat("1", bound.OSVersionBytes)); err != nil {
		t.Fatalf("SQL rejected authority byte budget: %v", err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_ade_minimum_refusal_slots SET minimum_os=$1 WHERE reason='os-version-unavailable'`, strings.Repeat("1", bound.OSVersionBytes+1)); err == nil {
		t.Fatal("SQL accepted oversized version")
	}
	// Different payloads still contend for the same instance-wide reason slot;
	// no retry can create another retained identity or a partial mixed payload.
	type concurrentResult struct {
		attempt aderefusal.Attempt
		err     error
	}
	results := make(chan concurrentResult, 8)
	start := make(chan struct{})
	for i := range 8 {
		go func(i int) {
			<-start
			a, err := r.Record(ctx, aderefusal.Input{Reason: aderefusal.SoftwareUpdateRequired, MinimumOS: "27", ObservedOS: "26." + strconv.Itoa(i), TargetOS: "27." + strconv.Itoa(i), CatalogueSnapshotID: uuid.New()})
			results <- concurrentResult{a, err}
		}(i)
	}
	close(start)
	committed := make(map[uuid.UUID]aderefusal.Attempt)
	for range 8 {
		result := <-results
		if result.err == nil {
			committed[result.attempt.AttemptID] = result.attempt
		} else if !errors.Is(result.err, aderefusal.ErrUnavailable) {
			t.Fatal(result.err)
		}
	}
	if len(committed) == 0 {
		t.Fatal("no concurrent recorder committed")
	}
	var winner aderefusal.Attempt
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT attempt_id,minimum_os,observed_os,target_os,catalogue_snapshot_id FROM mdm_ade_minimum_refusal_slots WHERE reason='software-update-required'`).Scan(&winner.AttemptID, &winner.MinimumOS, &winner.ObservedOS, &winner.TargetOS, &winner.CatalogueSnapshotID); err != nil {
		t.Fatal(err)
	}
	want, ok := committed[winner.AttemptID]
	if !ok || winner.MinimumOS != want.MinimumOS || *winner.ObservedOS != *want.ObservedOS || *winner.TargetOS != *want.TargetOS || *winner.CatalogueSnapshotID != *want.CatalogueSnapshotID {
		t.Fatal("concurrent replacements mixed attempt payloads")
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := aderefusal.Lock(ctx, tx); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := r.Record(bounded, inputs[0]); !errors.Is(err, aderefusal.ErrUnavailable) || bounded.Err() != nil {
		t.Fatalf("contention queued instead of refusing: %v context=%v", err, bounded.Err())
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	cancelled, cancelNow := context.WithCancel(ctx)
	cancelNow()
	if _, err := r.Record(cancelled, inputs[0]); !errors.Is(err, aderefusal.ErrUnavailable) {
		t.Fatal("cancelled request recorded")
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_class_policies SET display_name='invalid policy' WHERE retention_class='transient-auth-device-state'`); err != nil {
		t.Fatal(err)
	}
	if _, err := listRefusals(ctx, r, h); !errors.Is(err, aderefusal.ErrUnavailable) {
		t.Fatal("read fell back from invalid current policy")
	}
	if _, err := r.Record(ctx, inputs[0]); !errors.Is(err, aderefusal.ErrUnavailable) {
		t.Fatal("write fell back from invalid current policy")
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_minimum_refusal_slots`).Scan(&count); err != nil || count != len(inputs) {
		t.Fatal("failed writes changed slot cardinality")
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_class_policies SET display_name='Transient authentication and device state' WHERE retention_class='transient-auth-device-state';
 CREATE FUNCTION refusal_commit_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture commit failure'; END $$;
 CREATE CONSTRAINT TRIGGER refusal_commit_failure AFTER INSERT OR UPDATE ON mdm_ade_minimum_refusal_slots DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION refusal_commit_failure()`); err != nil {
		t.Fatal(err)
	}
	var previous uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT attempt_id FROM mdm_ade_minimum_refusal_slots WHERE reason=$1`, inputs[0].Reason).Scan(&previous); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Record(ctx, inputs[0]); !errors.Is(err, aderefusal.ErrUnavailable) {
		t.Fatalf("commit failure claimed durability: %v", err)
	}
	var retained uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT attempt_id FROM mdm_ade_minimum_refusal_slots WHERE reason=$1`, inputs[0].Reason).Scan(&retained); err != nil || retained != previous {
		t.Fatal("failed commit replaced old attempt")
	}
}

type interruptRefusalRunner struct {
	*databaseTimedRetentionRunner
	interrupted bool
}

func (r *interruptRefusalRunner) Run(ctx context.Context, in retention.RunInput) (retention.Result, error) {
	if in.Class == retention.ADEMinimumRefusals && !r.interrupted {
		r.interrupted = true
		return retention.Result{}, errInterruptedRetentionRun
	}
	return r.databaseTimedRetentionRunner.Run(ctx, in)
}

// Independent encoding of the published child-authority contract; do not ask
// the implementation to compute its own expected fingerprint.
func expectedRefusalFingerprint(revision uint64, window time.Duration) []byte {
	b := append([]byte("brewmdm.retention-revisioned-policy-authority/v1"), 0)
	values := make([]byte, 24)
	binary.BigEndian.PutUint64(values[:8], revision)
	if window < 0 {
		panic("retention window must not be negative")
	}
	binary.BigEndian.PutUint64(values[8:16], uint64(window)) //nolint:gosec // non-negative checked above.
	binary.BigEndian.PutUint64(values[16:], limits.RetentionMaintenanceV1RetentionDeletionBatchSize)
	b = append(b, values...)
	b = append(b, []byte("ade-minimum-refusals")...)
	digest := sha256.Sum256(b)
	return digest[:]
}

func TestADERefusalInterruptedParentKeepsBoundPolicyAndReceipt(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx := context.Background()
	configured := retentionpolicy.NewService(h.ApplicationPool())
	owner := seedRetentionPolicyOwner(ctx, t, h)
	initial, err := configured.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	change := func(revision uint64, days uint64, confirm bool, key string) (retentionpolicy.Policy, error) {
		req, err := retentionpolicy.NewUpdateRequest(owner.UserID, owner.ID, revision, key, "Exercise refusal retention policy custody", confirm, map[retentionpolicy.Class]*uint64{retentionpolicy.TransientAuthDeviceState: &days})
		if err != nil {
			return retentionpolicy.Policy{}, err
		}
		return configured.Update(ctx, req)
	}
	bound, err := change(initial.Revision, 30, false, "refusal-parent-bound-thirty")
	if err != nil {
		t.Fatal(err)
	}
	repo := refusalRepository(t, h)
	attempt, err := repo.Record(ctx, aderefusal.Input{Reason: aderefusal.UpdateNotSupported, MinimumOS: "27", ObservedOS: "26.1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_ade_minimum_refusal_slots SET received_at=clock_timestamp()-interval '5 days'`); err != nil {
		t.Fatal(err)
	}
	runtimePolicy := retention.NewRuntimePolicyService(h.ApplicationPool(), nil)
	if err := runtimePolicy.Ensure(ctx); err != nil {
		t.Fatal(err)
	}
	timed := &databaseTimedRetentionRunner{Service: retention.NewService(h.ApplicationPool(), audit.NewRetentionMaintenanceAppender()), harness: h, clocks: make(map[retention.Class]retentionDatabaseClockInterval)}
	runner := &interruptRefusalRunner{databaseTimedRetentionRunner: timed}
	task := RetentionClassesTask{TaskDomain: DomainRetention, Service: runner, PolicySource: runtimePolicy, ConfiguredPolicy: configured}
	scheduler, err := NewScheduler(h.ApplicationPool(), time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || !errors.Is(err, errInterruptedRetentionRun) {
		t.Fatalf("interrupt ran=%v err=%v", ran, err)
	}
	var parent uuid.UUID
	var original []byte
	var boundAt time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT run_id,policy,bound_at FROM retention_policy_run_snapshots`).Scan(&parent, &original, &boundAt); err != nil {
		t.Fatal(err)
	}
	firstChild := uuid.NewSHA1(parent, []byte(retention.RawInventoryEvidence))
	var firstReceipt []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(r) FROM retention_maintenance_receipts r WHERE run_id=$1`, firstChild).Scan(&firstReceipt); err != nil {
		t.Fatal(err)
	}
	if _, err := change(bound.Revision, 1, false, "refusal-shortening-unconfirmed"); !errors.Is(err, retentionpolicy.ErrShorteningConfirmationRequired) {
		t.Fatalf("shortening without confirmation=%v", err)
	}
	newer, err := change(bound.Revision, 1, true, "refusal-shortening-confirmed")
	if err != nil {
		t.Fatal(err)
	}
	if rows, err := listRefusals(ctx, repo, h); err != nil || len(rows) != 0 {
		t.Fatalf("current read did not hide five-day slot: rows=%d err=%v", len(rows), err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("resume ran=%v err=%v", ran, err)
	}
	var survives bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_minimum_refusal_slots WHERE attempt_id=$1)`, attempt.AttemptID).Scan(&survives); err != nil || !survives {
		t.Fatalf("bound 30-day parent deleted five-day slot after current policy shortened: survives=%v err=%v", survives, err)
	}
	var saved []byte
	var savedAt time.Time
	var savedRevision uint64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT policy,bound_at,revision FROM retention_policy_run_snapshots WHERE run_id=$1`, parent).Scan(&saved, &savedAt, &savedRevision); err != nil || !bytes.Equal(saved, original) || !savedAt.Equal(boundAt) || savedRevision != bound.Revision {
		t.Fatal("parent snapshot changed on resume")
	}
	var persisted []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(r) FROM retention_maintenance_receipts r WHERE run_id=$1`, firstChild).Scan(&persisted); err != nil || !bytes.Equal(firstReceipt, persisted) {
		t.Fatal("earlier child receipt changed")
	}
	assertReceipt := func(parent uuid.UUID, revision uint64, window time.Duration, deleted int64) []byte {
		t.Helper()
		var gotRevision uint64
		var cutoff time.Time
		var digest, encoded []byte
		var count int64
		child := uuid.NewSHA1(parent, []byte(retention.ADEMinimumRefusals))
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT policy_authority_revision,cutoff_at,policy_authority_fingerprint,affected_count,to_jsonb(r) FROM retention_maintenance_receipts r WHERE run_id=$1`, child).Scan(&gotRevision, &cutoff, &digest, &count, &encoded); err != nil {
			t.Fatal(err)
		}
		if gotRevision != revision || !bytes.Equal(digest, expectedRefusalFingerprint(revision, window)) || count != deleted {
			t.Fatalf("wrong refusal receipt revision=%d count=%d", gotRevision, count)
		}
		timed.assertCutoff(t, retention.ADEMinimumRefusals, cutoff, window)
		return encoded
	}
	originalReceipt := assertReceipt(parent, bound.Revision, 30*24*time.Hour, 0)
	// A completed child replays even while current policy is unavailable. There
	// is no second time sample or delete, and bound-policy validation still works.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_class_policies SET display_name='invalid current' WHERE retention_class='transient-auth-device-state'`); err != nil {
		t.Fatal(err)
	}
	if err := task.Run(ctx, parent.String(), 1); err != nil {
		t.Fatalf("bound replay required mutable singleton: %v", err)
	}
	var replay []byte
	child := uuid.NewSHA1(parent, []byte(retention.ADEMinimumRefusals))
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT to_jsonb(r) FROM retention_maintenance_receipts r WHERE run_id=$1`, child).Scan(&replay); err != nil || !bytes.Equal(replay, originalReceipt) {
		t.Fatal("committed child replay changed receipt")
	}
	boundSnapshot, err := bound.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	boundAuthority, err := retention.NewRevisionedPolicyAuthority(bound.Revision, retention.ADEMinimumRefusals, boundSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	freshRun := retention.RunInput{RunID: uuid.NewString(), Class: retention.ADEMinimumRefusals, Policy: boundSnapshot, Authority: boundAuthority}
	lockTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := aderefusal.Lock(ctx, lockTx); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 2*time.Second)
	if _, err := timed.Service.Run(bounded, freshRun); !errors.Is(err, retention.ErrUnavailable) || bounded.Err() != nil {
		t.Fatalf("sweep queued on refusal lock: %v context=%v", err, bounded.Err())
	}
	cancel()
	if err := lockTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if result, err := timed.Run(ctx, freshRun); err != nil || result.AffectedCount() != 0 {
		t.Fatalf("fresh bound sweep required mutable singleton: %v affected=%d", err, result.AffectedCount())
	}
	// Health must use the parent's configured execution classes and exact
	// child fingerprints, not the unrelated legacy scheduler cadence revision.
	if _, err := NewHealthService(h.ApplicationPool()).Read(ctx, owner.UserID, owner.ID); err != nil {
		t.Fatalf("configured health rejected bound receipts: %v", err)
	}
	var corrupt []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT policy_authority_fingerprint FROM retention_maintenance_receipts WHERE run_id=$1`, child).Scan(&corrupt); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET policy_authority_fingerprint=decode(repeat('00',32),'hex') WHERE run_id=$1`, child); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHealthService(h.ApplicationPool()).Read(ctx, owner.UserID, owner.ID); err == nil {
		t.Fatal("health accepted wrong refusal child fingerprint")
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_maintenance_receipts SET policy_authority_fingerprint=$1 WHERE run_id=$2`, corrupt, child); err != nil {
		t.Fatal(err)
	}
	if _, err := h.AdminPool().Exec(ctx, `UPDATE retention_class_policies SET display_name='Transient authentication and device state' WHERE retention_class='transient-auth-device-state'`); err != nil {
		t.Fatal(err)
	}
	// Advance only the disposable scheduler's due time, never host time.
	if _, err := h.AdminPool().Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at=clock_timestamp()-interval '1 minute',overdue_at=clock_timestamp()+interval '1 hour' WHERE domain='retention'`); err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("new parent ran=%v err=%v", ran, err)
	}
	var next uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT run_id FROM retention_policy_run_snapshots WHERE revision=$1`, newer.Revision).Scan(&next); err != nil || next == parent {
		t.Fatal("next parent did not bind current revision")
	}
	assertReceipt(next, newer.Revision, 24*time.Hour, 1)
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_minimum_refusal_slots`).Scan(&count); err != nil || count != 0 {
		t.Fatal("next parent's one-day policy did not physically delete slot")
	}
}
