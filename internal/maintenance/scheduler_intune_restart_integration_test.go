package maintenance

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestIntuneRestartReconcilesOnlyAnIdleDeadline(t *testing.T) {
	t.Parallel()
	const oldCadence, savedCadence = 4 * time.Hour, time.Hour
	for _, leased := range []bool{false, true} {
		name := "idle"
		if leased {
			name = "leased"
		}
		t.Run(name, func(t *testing.T) {
			pool := startMaintenanceSchema(t).ApplicationPool()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			exec := func(sql string, args ...any) {
				t.Helper()
				if _, err := pool.Exec(ctx, sql, args...); err != nil {
					t.Fatal(err)
				}
			}

			// The old deadline is still in the future, but the saved one has passed.
			var now time.Time
			if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			seedCompletion := func(domain Domain, completedAt time.Time) {
				exec(`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at) VALUES ($1, $2, $3, $4)`,
					uuid.New(), string(domain), completedAt.Add(-time.Minute), completedAt)
				exec(`INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at) VALUES ($1, $2, $3)`,
					string(domain), completedAt.Add(oldCadence), completedAt.Add(2*oldCadence))
			}
			controlCompletedAt := now.Add(-2 * time.Hour)
			seedCompletion(DomainInvitation, controlCompletedAt)
			completedAt := controlCompletedAt
			if leased {
				// Under the old cadence, the other scheduler's run was already due.
				completedAt = now.Add(-oldCadence - time.Minute)
			}
			seedCompletion(DomainExternalDeviceMetadata, completedAt)
			oldDue, oldOverdue := completedAt.Add(oldCadence), completedAt.Add(2*oldCadence)
			runID, owner, expiresAt := uuid.New(), uuid.New(), now.Add(time.Minute)
			if leased {
				exec(`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at) VALUES ($1, 'external_device_metadata', $2)`, runID, oldDue)
				exec(`UPDATE maintenance_domain_cursors SET run_id = $1, lease_owner = $2, lease_expires_at = $3
WHERE domain = 'external_device_metadata'`, runID, owner, expiresAt)
			}

			intune := &receiptTask{pool: pool, domain: DomainExternalDeviceMetadata}
			control := &receiptTask{pool: pool, domain: DomainInvitation}
			restarted, err := NewScheduler(pool, time.Minute, []Schedule{
				{Domain: DomainExternalDeviceMetadata, Cadence: savedCadence, BatchSize: 1},
				{Domain: DomainInvitation, Cadence: savedCadence, BatchSize: 1},
			}, []Task{intune, control})
			if err != nil {
				t.Fatal(err)
			}
			// Stop after the first drained pass instead of waiting for a real clock wake.
			runCtx, stop := context.WithCancel(ctx)
			defer stop()
			restarted.wakeOverride = func(context.Context) (time.Time, time.Time, error) {
				stop()
				return time.Time{}, time.Time{}, nil
			}
			if err := restarted.Run(runCtx); err != nil || ctx.Err() != nil {
				t.Fatalf("restart pass: %v (context: %v)", err, ctx.Err())
			}

			var due, overdue time.Time
			if err := pool.QueryRow(ctx, `SELECT next_due_at, overdue_at FROM maintenance_domain_cursors WHERE domain = 'invitation'`).Scan(&due, &overdue); err != nil {
				t.Fatal(err)
			}
			if !due.Equal(controlCompletedAt.Add(oldCadence)) || !overdue.Equal(controlCompletedAt.Add(2*oldCadence)) || control.count() != 0 {
				t.Fatalf("static control changed: due=%v overdue=%v calls=%d", due, overdue, control.count())
			}
			ids := intune.ids()
			if leased {
				var gotRun, gotOwner uuid.UUID
				var expires time.Time
				if err := pool.QueryRow(ctx, `SELECT run_id, lease_owner, lease_expires_at, next_due_at, overdue_at
FROM maintenance_domain_cursors WHERE domain = 'external_device_metadata'`).Scan(&gotRun, &gotOwner, &expires, &due, &overdue); err != nil {
					t.Fatal(err)
				}
				if gotRun != runID || gotOwner != owner || !expires.Equal(expiresAt) || !due.Equal(oldDue) || !overdue.Equal(oldOverdue) || len(ids) != 0 {
					t.Fatalf("restart changed the held Intune cursor or ran its task: due=%v overdue=%v expires=%v calls=%d", due, overdue, expires, len(ids))
				}
				return
			}
			if len(ids) != 1 {
				t.Fatalf("Intune claimed %d runs after restart, want 1 at the shortened deadline", len(ids))
			}
			var scheduled, completed time.Time
			if err := pool.QueryRow(ctx, `SELECT r.scheduled_at, r.completed_at, c.next_due_at, c.overdue_at
FROM maintenance_domain_runs r JOIN maintenance_domain_cursors c ON c.domain = r.domain
WHERE r.run_id = $1 AND r.domain = 'external_device_metadata'`, ids[0]).Scan(&scheduled, &completed, &due, &overdue); err != nil {
				t.Fatal(err)
			}
			if !scheduled.Equal(completedAt.Add(savedCadence)) || !due.Equal(completed.Add(savedCadence)) || !overdue.Equal(completed.Add(2*savedCadence)) {
				t.Fatalf("Intune used the wrong cadence: scheduled=%v due=%v overdue=%v", scheduled, due, overdue)
			}
		})
	}
}
