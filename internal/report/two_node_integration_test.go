package report

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

// The gate is the digest insert, which comes after the schedule lease commits.
// So the losing node meets the lease itself, not only a row lock.
func TestTwoNodesPrepareADueReportOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startDigestSchema(t)
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	scheduleID := uuid.New()
	due := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Minute)
	cadence := time.Duration(reportlimits.ReportV1DefaultScheduleCadenceSeconds) * time.Second
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$6)`, scheduleID, creator, int64(reportlimits.ReportV1DefaultScheduleCadenceSeconds), int64(reportlimits.ReportV1DefaultWindowSeconds), due, due.Add(-cadence)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'compliance-posture')`, scheduleID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, scheduleID, identity); err != nil {
		t.Fatal(err)
	}

	prepared := testdb.RaceTwoNodes(ctx, t, harness, pool, "report_digests", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
		worker := DueWorker{Pool: pool, Schedules: NewPostgreSQLScheduleStore(pool), Generator: fixedDigestGenerator{}, Outbox: NewPostgreSQLDigestOutboxWriter()}
		return worker.RunNextDue(ctx, time.Now().UTC())
	})
	if prepared[0] == prepared[1] {
		t.Fatalf("nodes that prepared the report = %v, want one", prepared)
	}
	var nextDue time.Time
	var digests, events int
	if err := pool.QueryRow(ctx, `SELECT next_due_at, (SELECT count(*) FROM report_digests), (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready') FROM report_schedules WHERE id=$1`, scheduleID).Scan(&nextDue, &digests, &events); err != nil {
		t.Fatal(err)
	}
	if !nextDue.Equal(due.Add(cadence)) || digests != 1 || events != 1 {
		t.Fatalf("next due %s digests=%d events=%d, want one digest and one step of the cadence", nextDue, digests, events)
	}
}
