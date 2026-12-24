package report

import (
	"context"
	"errors"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	reportlimits "github.com/m7kni/brewmdm-protocol/go/report"
)

func TestDigestOutboxWriterPersistsOneImmutableDigestAndOneOutboxIntent(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDigestSchema(t)
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	scheduleID := uuid.New()
	due := time.Now().UTC().Add(-time.Minute)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,1,1,$3,$3,$3)`, scheduleID, creator, due); err != nil {
		t.Fatal(err)
	}
	intent := DigestIntent{ScheduleID: scheduleID.String(), DueAt: due, Documents: []Document{{Type: CompliancePosture, Window: Window{Start: due.Add(-time.Hour), End: due}, GeneratedAt: due, Rows: []Row{{"kind": "summary", "compliant": int64(1)}}}}, RecipientEmailIdentityIDs: []string{identity.String()}}
	writer := NewPostgreSQLDigestOutboxWriter()
	for range 2 {
		if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return writer.EnqueueReportDigest(ctx, tx, intent) }); err != nil {
			t.Fatalf("enqueue digest: %v", err)
		}
	}
	changed := intent
	changed.Documents = append([]Document(nil), intent.Documents...)
	changed.Documents[0].Rows = []Row{{"kind": "summary", "compliant": int64(2)}}
	if err := storepkg.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error { return writer.EnqueueReportDigest(ctx, tx, changed) }); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed immutable digest error = %v", err)
	}
	var digests, recipients, receipts, events int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM report_digests), (SELECT count(*) FROM report_digest_recipients), (SELECT count(*) FROM report_digest_outbox_receipts), (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready')`).Scan(&digests, &recipients, &receipts, &events); err != nil {
		t.Fatal(err)
	}
	if digests != 1 || recipients != 1 || receipts != 1 || events != 1 {
		t.Fatalf("digest persistence = %d/%d/%d/%d, want one each", digests, recipients, receipts, events)
	}
	var addressColumns int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name='report_digest_recipients' AND column_name ILIKE '%address%'`).Scan(&addressColumns); err != nil {
		t.Fatal(err)
	}
	if addressColumns != 0 {
		t.Fatal("digest recipients gained an address column")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE report_digest_recipients SET state='leased', attempt_count=1, last_attempt_at=clock_timestamp()`); err != nil {
		t.Fatalf("lease recipient: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE report_digest_recipients SET state='queued'`); err == nil {
		t.Fatal("database accepted an invalid delivery-state rewind")
	}
}

func TestDueWorkerPreparesOneDigestThenAdvancesTheExactDueOccurrence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDigestSchema(t)
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	scheduleID := uuid.New()
	due := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Minute)
	cadence := time.Duration(reportlimits.ReportV1DefaultScheduleCadenceSeconds) * time.Second
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$6)`, scheduleID, creator, int64(reportlimits.ReportV1DefaultScheduleCadenceSeconds), int64(reportlimits.ReportV1DefaultWindowSeconds), due, due.Add(-cadence)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'compliance-posture')`, scheduleID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, scheduleID, identity); err != nil {
		t.Fatal(err)
	}
	worker := DueWorker{Pool: harness.ApplicationPool(), Schedules: NewPostgreSQLScheduleStore(harness.ApplicationPool()), Generator: fixedDigestGenerator{}, Outbox: NewPostgreSQLDigestOutboxWriter()}
	prepared, err := worker.RunNextDue(ctx, time.Now().UTC())
	if err != nil || !prepared {
		t.Fatalf("RunNextDue() = %v, %v", prepared, err)
	}
	var nextDue time.Time
	var digests, events int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT next_due_at, (SELECT count(*) FROM report_digests), (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready') FROM report_schedules WHERE id=$1`, scheduleID).Scan(&nextDue, &digests, &events); err != nil {
		t.Fatal(err)
	}
	if !nextDue.Equal(due.Add(cadence)) || digests != 1 || events != 1 {
		t.Fatalf("due outcome next=%s digests=%d events=%d", nextDue, digests, events)
	}
}

func TestDueWorkerLeasesOneDueOccurrenceAcrossConcurrentWorkers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDigestSchema(t)
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	scheduleID := uuid.New()
	due := time.Now().UTC().Truncate(time.Microsecond).Add(-time.Minute)
	cadence := time.Duration(reportlimits.ReportV1DefaultScheduleCadenceSeconds) * time.Second
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$6)`, scheduleID, creator, int64(reportlimits.ReportV1DefaultScheduleCadenceSeconds), int64(reportlimits.ReportV1DefaultWindowSeconds), due, due.Add(-cadence)); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'compliance-posture')`, scheduleID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, scheduleID, identity); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan struct {
		prepared bool
		err      error
	}, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			worker := DueWorker{Pool: harness.ApplicationPool(), Schedules: NewPostgreSQLScheduleStore(harness.ApplicationPool()), Generator: fixedDigestGenerator{}, Outbox: NewPostgreSQLDigestOutboxWriter()}
			prepared, err := worker.RunNextDue(ctx, time.Now().UTC())
			results <- struct {
				prepared bool
				err      error
			}{prepared, err}
		}()
	}
	close(start)
	workers.Wait()
	close(results)
	preparedCount := 0
	for result := range results {
		if result.err != nil {
			t.Fatalf("concurrent RunNextDue: %v", result.err)
		}
		if result.prepared {
			preparedCount++
		}
	}
	if preparedCount != 1 {
		t.Fatalf("prepared occurrences = %d, want exactly one", preparedCount)
	}
	var nextDue time.Time
	var digests, events int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT next_due_at, (SELECT count(*) FROM report_digests), (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready') FROM report_schedules WHERE id=$1`, scheduleID).Scan(&nextDue, &digests, &events); err != nil {
		t.Fatal(err)
	}
	if !nextDue.Equal(due.Add(cadence)) || digests != 1 || events != 1 {
		t.Fatalf("concurrent due outcome next=%s digests=%d events=%d", nextDue, digests, events)
	}
}

type fixedDigestGenerator struct{}

func (fixedDigestGenerator) Generate(_ context.Context, input Inputs) (Document, error) {
	return Document{Type: input.Type, Window: input.Window, GeneratedAt: input.GeneratedAt, Availability: Availability{Complete: true}, Rows: []Row{{"kind": "summary"}}}, nil
}

// startDigestSchema runs on the complete schema: report contacts are the verified OIDC
// contacts of #1667, whose fragment also changes users, SCIM and audit
// relations that a narrow fragment set lacks.
func startDigestSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("build digest schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
