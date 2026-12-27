package maintenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

// seedExpiredExports adds rows the transient cleanup deletes, one per unit of
// its batch.
func seedExpiredExports(ctx context.Context, t *testing.T, harness *testdb.Harness, count int) {
	t.Helper()
	pool, user := harness.ApplicationPool(), uuid.New()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	for range count {
		id := uuid.New()
		digest := sha256.Sum256([]byte(id.String()))
		if _, err := pool.Exec(ctx, `INSERT INTO materialized_export_jobs (id, created_by_user_id, idempotency_digest, model, source_at, row_count, created_at, expires_at) VALUES ($1, $2, $3, 'devices', clock_timestamp() - interval '1 day', 0, clock_timestamp() - interval '1 day', clock_timestamp() - interval '1 hour')`, id, user, digest[:]); err != nil {
			t.Fatal(err)
		}
	}
}

func countExports(ctx context.Context, t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM materialized_export_jobs`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

// A saved transient batch decides how many rows the next pass deletes, each run
// carries the batch it ran with, and health reads the receipt of each against
// that batch rather than the protocol default.
func TestTransientCleanupDeletesTheSavedBatchAndHealthReadsItsReceipt(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
	seedExpiredExports(ctx, t, harness, 6)
	task := TransientRetentionTask{Service: retention.NewService(pool, maintenanceRetentionAppender{}), Pool: pool}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 1000}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	scheduler.WithLiveSchedules(live.source)
	left := 6
	for _, batch := range []int{3, 2} {
		live.set(Schedule{Domain: DomainTransient, Cadence: time.Hour, BatchSize: batch}, nil)
		if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at = clock_timestamp() WHERE domain = 'transient'`); err != nil {
			t.Fatal(err)
		}
		if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
			t.Fatalf("batch %d: ran=%t err=%v", batch, ran, err)
		}
		left -= batch
		if got := countExports(ctx, t, pool); got != left {
			t.Fatalf("batch %d left %d rows, want %d", batch, got, left)
		}
		var bound, affected int64
		if err := pool.QueryRow(ctx, `SELECT run.transient_batch_size, receipt.affected_count FROM maintenance_domain_runs AS run
JOIN retention_maintenance_receipts AS receipt ON receipt.run_id = run.run_id
WHERE run.domain = 'transient' ORDER BY run.scheduled_at DESC LIMIT 1`).Scan(&bound, &affected); err != nil || bound != int64(batch) || affected != int64(batch) {
			t.Fatalf("run carries batch %d and deleted %d, %v; want %d", bound, affected, err, batch)
		}
		view, err := NewHealthService(pool).Read(ctx, userID.String(), sessionID.String())
		if err != nil || view.Domains[3].ReceiptState != "recorded" || view.Domains[3].BacklogState != "possible" {
			t.Fatalf("batch %d: health = %+v, %v", batch, view.Domains, err)
		}
	}
	// The last row does not fill the batch, so nothing waits behind it.
	if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at = clock_timestamp() WHERE domain = 'transient'`); err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran || countExports(ctx, t, pool) != 0 {
		t.Fatalf("last run: ran=%t err=%v left=%d", ran, err, countExports(ctx, t, pool))
	}
	view, err := NewHealthService(pool).Read(ctx, userID.String(), sessionID.String())
	if err != nil || view.Domains[3].BacklogState != "not-indicated" {
		t.Fatalf("health after a part batch = %+v, %v", view.Domains, err)
	}
	// Health still refuses a receipt made under another batch than its run's.
	if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_runs SET transient_batch_size = 999 WHERE domain = 'transient'`); err != nil {
		t.Fatal(err)
	}
	if _, err := NewHealthService(pool).Read(ctx, userID.String(), sessionID.String()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("health of a receipt under another batch = %v, want ErrUnavailable", err)
	}
}

// A run that is retried after the setting changed keeps the batch it started
// with: it reads its own receipt and deletes nothing more.
func TestARetriedTransientRunKeepsTheBatchItStartedWith(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	seedExpiredExports(ctx, t, harness, 5)
	task := TransientRetentionTask{Service: retention.NewService(pool, maintenanceRetentionAppender{}), Pool: pool}
	runID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at) VALUES ($1, 'transient', clock_timestamp())`, runID); err != nil {
		t.Fatal(err)
	}
	for _, batch := range []int{2, 4} {
		if err := task.Run(ctx, runID.String(), batch); err != nil {
			t.Fatalf("run given batch %d: %v", batch, err)
		}
		var bound int
		if err := pool.QueryRow(ctx, `SELECT transient_batch_size FROM maintenance_domain_runs WHERE run_id = $1`, runID).Scan(&bound); err != nil || bound != 2 {
			t.Fatalf("run given batch %d holds %d, %v; want the first 2", batch, bound, err)
		}
		if got := countExports(ctx, t, pool); got != 3 {
			t.Fatalf("run given batch %d left %d rows, want 3", batch, got)
		}
	}
	// A run the scheduler never claimed, or a batch outside the protocol, runs nothing.
	for name, attempt := range map[string]struct {
		runID string
		batch int
	}{
		"unknown run":    {uuid.NewString(), 2},
		"batch too high": {runID.String(), 10001},
		"batch of zero":  {runID.String(), 0},
		"not a run id":   {"transient", 2},
	} {
		if err := task.Run(ctx, attempt.runID, attempt.batch); !errors.Is(err, ErrUnavailable) {
			t.Errorf("%s: %v, want ErrUnavailable", name, err)
		}
	}
	if got := countExports(ctx, t, pool); got != 3 {
		t.Fatalf("a refused run left %d rows, want 3", got)
	}
	// Only a transient run carries a transient batch.
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, transient_batch_size) VALUES ($1, 'quota', clock_timestamp(), 2)`, uuid.New()); err == nil {
		t.Fatal("a quota run accepted a transient batch")
	}
}

func TestTransientRetryPreservesReceiptWrittenBeforeBatchBinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		batch   uint64
		corrupt bool
	}{
		{name: "protocol default", batch: limits.RetentionMaintenanceV1TransientMaintenanceBatchSize},
		{name: "retired environment override", batch: limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum},
		{name: "invalid authority", batch: limits.RetentionMaintenanceV1TransientMaintenanceBatchSize, corrupt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			harness := startMaintenanceSchema(t)
			ctx := context.Background()
			pool := harness.ApplicationPool()
			userID, sessionID := seedMaintenanceHealthSession(ctx, t, harness)
			seedExpiredExports(ctx, t, harness, 2)

			// The legacy worker committed its receipt but did not complete the
			// scheduler run. Seed that transaction outcome without a delete.
			runID := uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at)
VALUES ($1, 'transient', clock_timestamp() - interval '2 minutes')`, runID); err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at, run_id)
VALUES ('transient', clock_timestamp() - interval '2 minutes', clock_timestamp() + interval '1 hour', $1)`, runID); err != nil {
				t.Fatal(err)
			}
			fingerprint := healthStaticPolicyFingerprint(retention.TransientAuthDeviceState, transientRetentionPolicy(tc.batch))
			if tc.corrupt {
				fingerprint = make([]byte, sha256.Size)
			}
			var originalReceipt []byte
			if err := pool.QueryRow(ctx, `INSERT INTO retention_maintenance_receipts AS receipt
(run_id, retention_class, policy_authority_revision, policy_authority_fingerprint, cutoff_at, affected_count, completed_at)
VALUES ($1, 'transient-auth-device-state', 0, $2, clock_timestamp() - interval '1 day', 1, clock_timestamp() - interval '1 minute')
RETURNING to_jsonb(receipt)`, runID, fingerprint).Scan(&originalReceipt); err != nil {
				t.Fatal(err)
			}

			const savedBatch = 3
			task := TransientRetentionTask{Service: retention.NewService(pool, maintenanceRetentionAppender{}), Pool: pool}
			defaults := Schedule{Domain: DomainTransient, Cadence: time.Hour, BatchSize: int(limits.RetentionMaintenanceV1TransientMaintenanceBatchSize)}
			scheduler, err := NewScheduler(pool, time.Minute, []Schedule{defaults}, []Task{task})
			if err != nil {
				t.Fatal(err)
			}
			live := &liveValues{}
			live.set(Schedule{Domain: DomainTransient, Cadence: time.Hour, BatchSize: savedBatch}, nil)
			scheduler.WithLiveSchedules(live.source)
			ran, runErr := scheduler.RunOnce(ctx)
			if !ran {
				t.Fatalf("pending run was not claimed: %v", runErr)
			}
			if tc.corrupt {
				if !errors.Is(runErr, retention.ErrPolicyAuthorityDrift) {
					t.Fatalf("invalid receipt: %v, want policy authority drift", runErr)
				}
			} else if runErr != nil {
				t.Fatalf("retry of committed receipt under saved batch %d: %v", savedBatch, runErr)
			}

			var replayedReceipt []byte
			var bound pgtype.Int8
			var completed pgtype.Timestamptz
			var attached pgtype.UUID
			if err := pool.QueryRow(ctx, `SELECT to_jsonb(receipt), run.transient_batch_size, run.completed_at, cursor.run_id
FROM retention_maintenance_receipts AS receipt
JOIN maintenance_domain_runs AS run ON run.run_id = receipt.run_id
JOIN maintenance_domain_cursors AS cursor ON cursor.domain = run.domain
WHERE receipt.run_id = $1`, runID).Scan(&replayedReceipt, &bound, &completed, &attached); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(replayedReceipt, originalReceipt) || countExports(ctx, t, pool) != 2 {
				t.Fatal("retry rewrote the receipt or removed more expired rows")
			}
			if tc.corrupt {
				if bound.Valid || completed.Valid || !samePGUUID(attached, pgconv.UUID(runID)) {
					t.Fatal("invalid receipt was bound or its pending run was lost")
				}
				return
			}
			if !bound.Valid || bound.Int64 != int64(tc.batch) || !completed.Valid || attached.Valid { // #nosec G115 -- the test uses protocol-bounded batches.
				t.Fatalf("retry bound %v and completed %v, cursor %v; want completed legacy batch %d with no attached run", bound, completed, attached, tc.batch)
			}
			view, err := NewHealthService(pool).Read(ctx, userID.String(), sessionID.String())
			if err != nil || len(view.Domains) != len(expectedMaintenanceHealthDomains) || view.Domains[3].ReceiptState != "recorded" {
				t.Fatalf("health did not recognise the original receipt: %+v, %v", view.Domains, err)
			}
		})
	}
}
