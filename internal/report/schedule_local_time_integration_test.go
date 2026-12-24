package report

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func localScheduleInput(identity uuid.UUID, kind ScheduleKind, clock string, day *int16, zone string) ScheduleInput {
	return ScheduleInput{Types: []Type{CompliancePosture}, WindowSeconds: scheduleTestLimits().DefaultWindowSeconds, RecipientEmailIdentityIDs: []string{identity.String()},
		ScheduleKind: kind, LocalTime: clock, LocalWeekday: day, TimeZone: zone}
}

func TestScheduleServiceSavesPreviewsAndReloadsLocalSchedules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	userID, sessionID, identity := seedScheduleAuthority(ctx, t, harness)
	service, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	user, session := userID.String(), sessionID.String()
	// A preview and a save read the database clock moments apart, so a time
	// twelve hours away cannot fall between them.
	clock := time.Now().UTC().Add(12 * time.Hour).Format("15:04")
	daily := localScheduleInput(identity, ScheduleDaily, clock, nil, "UTC")
	preview, err := service.PreviewNextRun(ctx, user, session, daily.timing())
	if err != nil {
		t.Fatalf("preview: %v", err)
	}
	created, err := service.Create(ctx, user, session, "create-daily", daily)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.ScheduleKind != ScheduleDaily || created.LocalTime != clock || created.LocalWeekday != nil || created.TimeZone != "UTC" || created.CadenceSeconds != 86400 || created.WindowSeconds != daily.WindowSeconds {
		t.Fatalf("created = %#v", created)
	}
	if !created.NextDueAt.Equal(preview.NextDueAt) || !created.NextDueAt.After(created.CreatedAt) || created.NextDueAt.Format("15:04:05") != clock+":00" {
		t.Fatalf("created next run %s, preview %s", created.NextDueAt, preview.NextDueAt)
	}
	// The same request with the nominal cadence spelled out is the same request.
	spelled := daily
	spelled.CadenceSeconds = 86400
	if replayed, err := service.Create(ctx, user, session, "create-daily", spelled); err != nil || replayed.ID != created.ID {
		t.Fatalf("create replay = %#v, %v", replayed, err)
	}

	// An edit that leaves the timing alone keeps the next run.
	same := daily
	same.Types, same.WindowSeconds, same.ExpectedUpdatedAt = []Type{SoftwareInventory}, 7200, created.UpdatedAt.Format(time.RFC3339Nano)
	kept, err := service.Update(ctx, user, session, "keep-timing", created.ID, same)
	if err != nil || !kept.NextDueAt.Equal(created.NextDueAt) || kept.WindowSeconds != 7200 {
		t.Fatalf("edit without a timing change = %#v, %v", kept, err)
	}

	day := weekdayOf(time.Now().UTC().AddDate(0, 0, 3).Weekday())
	weekly := localScheduleInput(identity, ScheduleWeekly, clock, day, "America/New_York")
	weekly.ExpectedUpdatedAt = kept.UpdatedAt.Format(time.RFC3339Nano)
	preview, err = service.PreviewNextRun(ctx, user, session, weekly.timing())
	if err != nil {
		t.Fatalf("weekly preview: %v", err)
	}
	updated, err := service.Update(ctx, user, session, "to-weekly", created.ID, weekly)
	if err != nil || updated.ScheduleKind != ScheduleWeekly || updated.CadenceSeconds != 604800 || updated.LocalWeekday == nil || *updated.LocalWeekday != *day || !updated.NextDueAt.Equal(preview.NextDueAt) {
		t.Fatalf("weekly edit = %#v, %v; preview %s", updated, err, preview.NextDueAt)
	}
	if replayed, err := service.Update(ctx, user, session, "to-weekly", created.ID, weekly); err != nil || !replayed.UpdatedAt.Equal(updated.UpdatedAt) {
		t.Fatalf("edit replay = %#v, %v", replayed, err)
	}
	listed, err := service.List(ctx, user, session, ScheduleListInput{})
	if err != nil || len(listed.Items) != 1 {
		t.Fatalf("list = %#v, %v", listed, err)
	}
	if got := listed.Items[0]; got.ScheduleKind != ScheduleWeekly || got.LocalTime != clock || got.LocalWeekday == nil || *got.LocalWeekday != *day || got.TimeZone != "America/New_York" || !got.NextDueAt.Equal(updated.NextDueAt) || len(got.Recipients) != 1 || got.Recipients[0].EmailIdentityID != identity.String() {
		t.Fatalf("reloaded = %#v", got)
	}

	// Back to an interval clears every local column.
	interval := ScheduleInput{Types: []Type{CompliancePosture}, WindowSeconds: 3600, CadenceSeconds: 7200, RecipientEmailIdentityIDs: []string{identity.String()}, ExpectedUpdatedAt: updated.UpdatedAt.Format(time.RFC3339Nano)}
	back, err := service.Update(ctx, user, session, "to-interval", created.ID, interval)
	if err != nil || back.ScheduleKind != ScheduleInterval || back.LocalTime != "" || back.LocalWeekday != nil || back.TimeZone != "" || !back.NextDueAt.Equal(back.UpdatedAt.Add(2*time.Hour)) {
		t.Fatalf("interval edit = %#v, %v", back, err)
	}
	// An interval edit of an interval schedule keeps its next run, as before.
	interval.CadenceSeconds, interval.ExpectedUpdatedAt, interval.ScheduleKind = 3600, back.UpdatedAt.Format(time.RFC3339Nano), ScheduleInterval
	again, err := service.Update(ctx, user, session, "interval-again", created.ID, interval)
	if err != nil || again.CadenceSeconds != 3600 || !again.NextDueAt.Equal(back.NextDueAt) {
		t.Fatalf("interval cadence edit = %#v, %v", again, err)
	}

	for name, bad := range map[string]ScheduleInput{
		"unknown zone":        localScheduleInput(identity, ScheduleDaily, "09:00", nil, "Mars/Olympus_Mons"),
		"server zone":         localScheduleInput(identity, ScheduleDaily, "09:00", nil, "Local"),
		"weekly without day":  localScheduleInput(identity, ScheduleWeekly, "09:00", nil, "UTC"),
		"daily with a day":    localScheduleInput(identity, ScheduleDaily, "09:00", day, "UTC"),
		"unknown kind":        localScheduleInput(identity, "yearly", "09:00", nil, "UTC"),
		"interval with clock": {Types: []Type{CompliancePosture}, WindowSeconds: 3600, CadenceSeconds: 3600, RecipientEmailIdentityIDs: []string{identity.String()}, LocalTime: "09:00"},
		"cadence not nominal": {Types: []Type{CompliancePosture}, WindowSeconds: 3600, CadenceSeconds: 3600, RecipientEmailIdentityIDs: []string{identity.String()}, ScheduleKind: ScheduleDaily, LocalTime: "09:00", TimeZone: "UTC"},
	} {
		if _, err := service.Create(ctx, user, session, "refused "+name, bad); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("create with %s = %v, want invalid input", name, err)
		}
	}
	if _, err := service.PreviewNextRun(ctx, user, session, ScheduleTiming{Kind: ScheduleDaily, LocalTime: "09:00", TimeZone: "Mars/Olympus_Mons"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("preview of an unknown zone = %v", err)
	}
	if _, err := service.PreviewNextRun(ctx, user, uuid.NewString(), daily.timing()); !errors.Is(err, ErrForbidden) {
		t.Fatalf("preview without a session = %v", err)
	}
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM report_schedule_mutation_receipts WHERE schedule_id=$1::uuid AND actor_user_id=$2`, created.ID, userID).Scan(&receipts); err != nil || receipts != 5 {
		t.Fatalf("mutation receipts = %d, %v; want 5", receipts, err)
	}
}

func seedDueSchedule(ctx context.Context, t *testing.T, harness *testdb.Harness, creator, identity uuid.UUID, due time.Time, timing ScheduleTiming) string {
	t.Helper()
	id := uuid.New()
	kind, clock, weekday, monthDay, zone := timing.arguments()
	created := due
	if now := time.Now().UTC(); created.After(now) {
		created = now
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,schedule_kind,local_time,local_weekday,local_month_day,time_zone)
VALUES($1,$2,$3,3600,$4,$5,$5,$6,$7::text::time,$8,$9,$10)`, id, creator, int64(timing.CadenceSeconds), due, created.Add(-time.Hour), kind, clock, weekday, monthDay, zone); err != nil { // #nosec G115 -- fixture cadence.
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_types(schedule_id,report_type) VALUES($1,'compliance-posture')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedule_recipients(schedule_id,email_identity_id) VALUES($1,$2)`, id, identity); err != nil {
		t.Fatal(err)
	}
	return id.String()
}

// The worker prepares exactly the next run the console displays, through the
// spring gap and the autumn repeat.
func TestDueWorkerDeliversDisplayedLocalRunsAcrossBothClockChanges(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		timing ScheduleTiming
		runs   []string
	}{
		"daily skipped": {ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: "01:30", TimeZone: "Europe/London"},
			[]string{"2025-03-29T01:30:00Z", "2025-03-30T01:00:00Z", "2025-03-31T00:30:00Z", "2025-04-01T00:30:00Z"}},
		"daily repeated": {ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: "01:30", TimeZone: "Europe/London"},
			[]string{"2025-10-25T00:30:00Z", "2025-10-26T00:30:00Z", "2025-10-27T01:30:00Z", "2025-10-28T01:30:00Z"}},
		"weekly spring": {ScheduleTiming{Kind: ScheduleWeekly, CadenceSeconds: 604800, LocalTime: "09:00", LocalWeekday: weekdayOf(time.Monday), TimeZone: "Europe/London"},
			[]string{"2025-03-24T09:00:00Z", "2025-03-31T08:00:00Z", "2025-04-07T08:00:00Z"}},
		"weekly autumn": {ScheduleTiming{Kind: ScheduleWeekly, CadenceSeconds: 604800, LocalTime: "09:00", LocalWeekday: weekdayOf(time.Monday), TimeZone: "Europe/London"},
			[]string{"2025-10-20T08:00:00Z", "2025-10-27T09:00:00Z", "2025-11-03T09:00:00Z"}},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			harness := startDigestSchema(t)
			creator, session, identity := seedScheduleAuthority(ctx, t, harness)
			id := seedDueSchedule(ctx, t, harness, creator, identity, utcInstant(t, test.runs[0]), test.timing)
			service, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
			if err != nil {
				t.Fatal(err)
			}
			worker := DueWorker{Pool: harness.ApplicationPool(), Schedules: NewPostgreSQLScheduleStore(harness.ApplicationPool()), Generator: fixedDigestGenerator{}, Outbox: NewPostgreSQLDigestOutboxWriter()}
			for index, want := range test.runs {
				listed, err := service.List(ctx, creator.String(), session.String(), ScheduleListInput{})
				if err != nil || len(listed.Items) != 1 || !listed.Items[0].NextDueAt.Equal(utcInstant(t, want)) {
					t.Fatalf("displayed run %d = %#v, %v; want %s", index, listed.Items, err, want)
				}
				if prepared, err := worker.RunNextDue(ctx, time.Now().UTC()); err != nil || !prepared {
					t.Fatalf("run %d = %v, %v", index, prepared, err)
				}
				var latest time.Time
				var digests, events int
				if err := harness.ApplicationPool().QueryRow(ctx, `SELECT max(due_at), count(*), (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready') FROM report_digests WHERE schedule_id=$1::uuid`, id).Scan(&latest, &digests, &events); err != nil {
					t.Fatal(err)
				}
				if !latest.Equal(utcInstant(t, want)) || digests != index+1 || events != index+1 {
					t.Fatalf("delivered run %d = %s with %d digests and %d events, want %s", index, latest, digests, events, want)
				}
			}
		})
	}
}

type failingDigestWriter struct{}

func (failingDigestWriter) EnqueueReportDigest(context.Context, pgx.Tx, DigestIntent) error {
	return errors.New("outbox is unavailable")
}

func TestRetryingALocalRunDeliversItOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDigestSchema(t)
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	timing := ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: "01:30", TimeZone: "Europe/London"}
	due := time.Now().UTC().Truncate(time.Minute).Add(-time.Minute)
	id := seedDueSchedule(ctx, t, harness, creator, identity, due, timing)
	store := NewPostgreSQLScheduleStore(harness.ApplicationPool())
	failing := DueWorker{Pool: harness.ApplicationPool(), Schedules: store, Generator: fixedDigestGenerator{}, Outbox: failingDigestWriter{}}
	working := failing
	working.Outbox = NewPostgreSQLDigestOutboxWriter()
	now := time.Now().UTC()
	if prepared, err := failing.RunNextDue(ctx, now); err == nil || prepared {
		t.Fatalf("failing run = %v, %v", prepared, err)
	}
	// The failed attempt's lease holds the run until it expires.
	if prepared, err := working.RunNextDue(ctx, time.Now().UTC()); err != nil || prepared {
		t.Fatalf("run under a live lease = %v, %v", prepared, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE report_schedules SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1::uuid`, id); err != nil {
		t.Fatal(err)
	}
	if prepared, err := working.RunNextDue(ctx, time.Now().UTC()); err != nil || !prepared {
		t.Fatalf("retry = %v, %v", prepared, err)
	}
	var digests int
	var first, next time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*), min(due_at), (SELECT next_due_at FROM report_schedules WHERE id=$1::uuid) FROM report_digests WHERE schedule_id=$1::uuid`, id).Scan(&digests, &first, &next); err != nil {
		t.Fatal(err)
	}
	want, err := NextOccurrence(timing, due)
	if err != nil || digests != 1 || !first.Equal(due) || !next.Equal(want) {
		t.Fatalf("retry left %d digests from %s and next run %s; want one from %s and %s (%v)", digests, first, next, due, want, err)
	}
	// The replayed occurrence is refused by its lease generation and its due time.
	err = pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error { return store.MarkEnqueued(ctx, tx, id, due, 1) })
	if err == nil {
		t.Fatal("a settled occurrence was advanced again")
	}
}

func TestFailedWeeklyRunIsRetriedAfterItsLease(t *testing.T) {
	t.Parallel()
	harness := startDigestSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	pool := harness.ApplicationPool()
	// Backdate the failed attempt on the database clock so the real retry
	// can run once its lease is past, without waiting or altering the lease.
	var attempt time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()-interval '10 minutes'`).Scan(&attempt); err != nil {
		t.Fatal(err)
	}
	due := attempt.UTC().Truncate(time.Minute).Add(-time.Minute)
	timing := ScheduleTiming{Kind: ScheduleWeekly, CadenceSeconds: 604800, LocalTime: due.Format("15:04"), LocalWeekday: weekdayOf(due.Weekday()), TimeZone: "UTC"}
	id := seedDueSchedule(ctx, t, harness, creator, identity, due, timing)
	worker := DueWorker{Pool: pool, Schedules: NewPostgreSQLScheduleStore(pool), Generator: fixedDigestGenerator{}, Outbox: failingDigestWriter{}}
	if prepared, err := worker.RunNextDue(ctx, attempt); prepared || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("failed weekly report = %v, %v; want enqueue failure", prepared, err)
	}
	var expiry time.Time
	if err := pool.QueryRow(ctx, `SELECT lease_until FROM report_schedules WHERE id=$1::uuid`, id).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	if got := expiry.Sub(attempt); got != 5*time.Minute {
		t.Fatalf("failed weekly report holds its lease for %s; want five minutes", got)
	}
	assertReportOccurrenceState(ctx, t, harness, id, due, due, 0)
	worker.Outbox = NewPostgreSQLDigestOutboxWriter()
	if prepared, err := worker.RunNextDue(ctx, expiry.Add(-time.Microsecond)); prepared || err != nil {
		t.Fatalf("run before lease expiry = %v, %v; want idle", prepared, err)
	}
	var retryAt time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&retryAt); err != nil {
		t.Fatal(err)
	}
	if prepared, err := worker.RunNextDue(ctx, retryAt); !prepared || err != nil {
		t.Fatalf("run after lease expiry = %v, %v; want the retry", prepared, err)
	}
	assertReportOccurrenceState(ctx, t, harness, id, due, due.AddDate(0, 0, 7), 1)
}

// lateDigestGenerator returns a valid document even after the worker's own
// deadline. On an unbounded worker it returns promptly instead of waiting for
// cancellation of the whole test, which would also cancel the transaction.
type lateDigestGenerator struct{ callerDeadline time.Time }

func (generator lateDigestGenerator) Generate(ctx context.Context, input Inputs) (Document, error) {
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(generator.callerDeadline) {
		<-ctx.Done()
	}
	return fixedDigestGenerator{}.Generate(ctx, input)
}

func TestOverrunningRunEndsAtItsBoundAndIsRetried(t *testing.T) {
	t.Parallel()
	harness := startDigestSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	callerDeadline, _ := ctx.Deadline()
	creator, _, identity := seedScheduleAuthority(ctx, t, harness)
	pool := harness.ApplicationPool()
	var attempt time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&attempt); err != nil {
		t.Fatal(err)
	}
	due := attempt.UTC().Truncate(time.Minute).Add(-time.Minute)
	timing := ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: due.Format("15:04"), TimeZone: "UTC"}
	id := seedDueSchedule(ctx, t, harness, creator, identity, due, timing)
	worker := DueWorker{Pool: pool, Schedules: NewPostgreSQLScheduleStore(pool), Generator: lateDigestGenerator{callerDeadline}, Outbox: NewPostgreSQLDigestOutboxWriter()}
	if prepared, err := worker.RunNextDue(ctx, attempt); prepared || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("overrunning run = %v, %v (caller %v); want the generation bound", prepared, err, ctx.Err())
	}
	worker.Generator = fixedDigestGenerator{}
	var expiry, current time.Time
	if err := pool.QueryRow(ctx, `SELECT lease_until, clock_timestamp() FROM report_schedules WHERE id=$1::uuid`, id).Scan(&expiry, &current); err != nil {
		t.Fatal(err)
	}
	if !current.Before(expiry) {
		t.Fatal("generation outlived the lease")
	}
	if prepared, err := worker.RunNextDue(ctx, current); prepared || err != nil {
		t.Fatalf("run under a live lease = %v, %v; want idle", prepared, err)
	}
	assertReportOccurrenceState(ctx, t, harness, id, due, due, 0)

	// Move the fixture lease to PostgreSQL's present, not the worker clock to
	// the future: report_digests requires generated_at <= created_at.
	if err := pool.QueryRow(ctx, `UPDATE report_schedules SET lease_until=clock_timestamp()
WHERE id=$1::uuid RETURNING lease_until`, id).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	if prepared, err := worker.RunNextDue(ctx, expiry); !prepared || err != nil {
		t.Fatalf("run at lease expiry = %v, %v; want the retry", prepared, err)
	}
	assertReportOccurrenceState(ctx, t, harness, id, due, due.AddDate(0, 0, 1), 1)
}

func assertReportOccurrenceState(ctx context.Context, t *testing.T, harness *testdb.Harness, id string, due, wantNext time.Time, wantCount int) {
	t.Helper()
	var next time.Time
	var digests, occurrenceDigests, events int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT next_due_at FROM report_schedules WHERE id=$1::uuid),
 count(*), count(*) FILTER (WHERE due_at=$2),
 (SELECT count(*) FROM outbox_events WHERE topic='report.digest-ready')
FROM report_digests WHERE schedule_id=$1::uuid`, id, due).Scan(&next, &digests, &occurrenceDigests, &events); err != nil {
		t.Fatal(err)
	}
	if !next.Equal(wantNext) || digests != wantCount || occurrenceDigests != wantCount || events != wantCount {
		t.Fatalf("next due = %s, digests = %d (%d for %s), outbox intents = %d; want %s and %d of each", next, digests, occurrenceDigests, due, events, wantNext, wantCount)
	}
}

func TestEditingALocalScheduleNeverRepeatsAnOccurrence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startDigestSchema(t)
	creator, session, identity := seedScheduleAuthority(ctx, t, harness)
	service, err := NewScheduleService(harness.ApplicationPool(), scheduleTestLimits(), fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	edit := func(key, id string, input ScheduleInput) ScheduleView {
		t.Helper()
		var updated time.Time
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT updated_at FROM report_schedules WHERE id=$1::uuid`, id).Scan(&updated); err != nil {
			t.Fatal(err)
		}
		input.ExpectedUpdatedAt = updated.UTC().Format(time.RFC3339Nano)
		view, err := service.Update(ctx, creator.String(), session.String(), key, id, input)
		if err != nil {
			t.Fatalf("%s: %v", key, err)
		}
		return view
	}

	t.Run("a run already prepared", func(t *testing.T) {
		// The preparing process may run slightly ahead of the editor's clock.
		clock := time.Now().UTC().Add(12 * time.Hour)
		prepared := clock.Truncate(time.Minute)
		id := seedDueSchedule(ctx, t, harness, creator, identity, prepared, ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: clock.Format("15:04"), TimeZone: "UTC"})
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_digests(id,schedule_id,due_at,generated_at,documents,created_at) VALUES($1,$2::uuid,$3,$3,'[{}]',$3)`, uuid.New(), id, prepared); err != nil {
			t.Fatal(err)
		}
		edit("prepared-away", id, localScheduleInput(identity, ScheduleDaily, clock.Add(time.Hour).Format("15:04"), nil, "UTC"))
		back := edit("prepared-back", id, localScheduleInput(identity, ScheduleDaily, clock.Format("15:04"), nil, "UTC"))
		if !back.NextDueAt.Equal(prepared.AddDate(0, 0, 1)) {
			t.Fatalf("next run after editing back = %s, want %s", back.NextDueAt, prepared.AddDate(0, 0, 1))
		}
	})

	t.Run("a run in flight", func(t *testing.T) {
		due := time.Now().UTC().Truncate(time.Minute).Add(-time.Minute)
		id := seedDueSchedule(ctx, t, harness, creator, identity, due, ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: due.Format("15:04"), TimeZone: "UTC"})
		store := NewPostgreSQLScheduleStore(harness.ApplicationPool())
		claimed, ok, err := store.NextDue(ctx, time.Now().UTC())
		if err != nil || !ok || claimed.Schedule.ID != id {
			t.Fatalf("claim = %#v, %v, %v", claimed, ok, err)
		}
		moved := edit("in-flight", id, localScheduleInput(identity, ScheduleDaily, due.Add(12*time.Hour).Format("15:04"), nil, "UTC"))
		err = pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
			return store.MarkEnqueued(ctx, tx, id, claimed.DueAt, claimed.LeaseGeneration)
		})
		if err == nil {
			t.Fatal("the edited schedule's old occurrence was recorded")
		}
		// The new run is not held back by the retired lease.
		next, ok, err := store.NextDue(ctx, moved.NextDueAt)
		if err != nil || !ok || next.Schedule.ID != id || !next.DueAt.Equal(moved.NextDueAt) || next.LeaseGeneration != claimed.LeaseGeneration+1 {
			t.Fatalf("claim after the edit = %#v, %v, %v; want %s", next, ok, err, moved.NextDueAt)
		}
	})

	t.Run("an unchanged timing keeps its lease", func(t *testing.T) {
		due := time.Now().UTC().Truncate(time.Minute).Add(-time.Minute)
		timing := ScheduleTiming{Kind: ScheduleDaily, CadenceSeconds: 86400, LocalTime: due.Format("15:04"), TimeZone: "UTC"}
		id := seedDueSchedule(ctx, t, harness, creator, identity, due, timing)
		store := NewPostgreSQLScheduleStore(harness.ApplicationPool())
		claimed, ok, err := store.NextDue(ctx, time.Now().UTC())
		if err != nil || !ok || claimed.Schedule.ID != id {
			t.Fatalf("claim = %#v, %v, %v", claimed, ok, err)
		}
		unchanged := localScheduleInput(identity, ScheduleDaily, due.Format("15:04"), nil, "UTC")
		unchanged.WindowSeconds = 3600 // Match the one-hour window in seedDueSchedule.
		edit("same-timing", id, unchanged)
		if err := pgx.BeginFunc(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
			return store.MarkEnqueued(ctx, tx, id, claimed.DueAt, claimed.LeaseGeneration)
		}); err != nil {
			t.Fatalf("the leased run could not be recorded: %v", err)
		}
		var next time.Time
		if err := harness.ApplicationPool().QueryRow(ctx, `SELECT next_due_at FROM report_schedules WHERE id=$1::uuid`, id).Scan(&next); err != nil || !next.Equal(due.AddDate(0, 0, 1)) {
			t.Fatalf("next run = %s, %v", next, err)
		}
	})
}

func TestReportScheduleSchemaClosesTimingCombinations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportScheduleSchema(t)
	creator, _, _ := seedScheduleAuthority(ctx, t, harness)
	insert := func(kind, clock, weekday, monthDay, zone any) error {
		_, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO report_schedules(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,schedule_kind,local_time,local_weekday,local_month_day,time_zone)
VALUES($1,$2,86400,3600,clock_timestamp(),now(),now(),$3,$4::text::time,$5,$6,$7)`, uuid.New(), creator, kind, clock, weekday, monthDay, zone)
		return err
	}
	for _, accepted := range [][5]any{
		{"interval", nil, nil, nil, nil}, {"daily", "09:00", nil, nil, "UTC"}, {"weekly", "09:00", 0, nil, "UTC"}, {"weekly", "09:00", 6, nil, "UTC"},
		{"monthly", "09:00", nil, 1, "UTC"}, {"monthly", "09:00", nil, 31, "UTC"},
	} {
		if err := insert(accepted[0], accepted[1], accepted[2], accepted[3], accepted[4]); err != nil {
			t.Errorf("%v is refused: %v", accepted, err)
		}
	}
	for _, refused := range [][5]any{
		{"interval", "09:00", nil, nil, nil}, {"interval", nil, 1, nil, nil}, {"interval", nil, nil, nil, "UTC"}, {"interval", nil, nil, 1, nil},
		{"daily", nil, nil, nil, "UTC"}, {"daily", "09:00", nil, nil, nil}, {"daily", "09:00", 1, nil, "UTC"}, {"daily", "09:00", nil, 31, "UTC"},
		{"weekly", "09:00", nil, nil, "UTC"}, {"weekly", nil, 1, nil, "UTC"}, {"weekly", "09:00", 1, nil, nil}, {"weekly", "09:00", 7, nil, "UTC"}, {"weekly", "09:00", -1, nil, "UTC"},
		{"weekly", "09:00", 1, 31, "UTC"}, {"monthly", "09:00", nil, nil, "UTC"}, {"monthly", "09:00", 1, 31, "UTC"},
		{"monthly", "09:00", nil, 0, "UTC"}, {"monthly", "09:00", nil, 32, "UTC"}, {"monthly", nil, nil, 1, "UTC"}, {"monthly", "09:00", nil, 1, nil},
	} {
		if err := insert(refused[0], refused[1], refused[2], refused[3], refused[4]); err == nil {
			t.Errorf("%v is accepted", refused)
		}
	}
}
