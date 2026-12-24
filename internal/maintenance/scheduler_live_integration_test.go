package maintenance

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/dbquery"
)

// liveValues is a LiveScheduleSource a test changes while the scheduler runs,
// standing in for the runtime settings.
type liveValues struct {
	mu       sync.Mutex
	schedule Schedule
	err      error
}

func (live *liveValues) set(schedule Schedule, err error) {
	live.mu.Lock()
	defer live.mu.Unlock()
	live.schedule, live.err = schedule, err
}

func (live *liveValues) source(_ context.Context, domain Domain) (Schedule, bool, error) {
	live.mu.Lock()
	defer live.mu.Unlock()
	if domain != live.schedule.Domain {
		return Schedule{}, false, nil
	}
	return live.schedule, true, live.err
}

// batchTask records the batch size each pass was given.
type batchTask struct {
	domain  Domain
	mu      sync.Mutex
	batches []int
}

func (task *batchTask) Domain() Domain { return task.domain }

func (task *batchTask) Run(_ context.Context, _ string, batch int) error {
	task.mu.Lock()
	defer task.mu.Unlock()
	task.batches = append(task.batches, batch)
	return nil
}

func (task *batchTask) seen() []int {
	task.mu.Lock()
	defer task.mu.Unlock()
	return append([]int(nil), task.batches...)
}

// A saved batch size reaches the next pass, and a saved cadence moves the next
// due time of a waiting job, both without rebuilding the scheduler. A value the
// scheduler cannot use leaves the protocol schedule in force.
func TestSchedulerAppliesALiveBatchToTheNextPassAndACadenceToTheNextDueTime(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	task := &batchTask{domain: DomainQuota}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(Schedule{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 20}, nil)
	scheduler.WithLiveSchedules(live.source)

	gap := func() time.Duration {
		t.Helper()
		var gap time.Duration
		if err := pool.QueryRow(ctx, `SELECT c.next_due_at - r.completed_at FROM maintenance_domain_cursors c, maintenance_domain_runs r
WHERE c.domain = 'quota' AND r.domain = 'quota' AND r.completed_at IS NOT NULL ORDER BY r.completed_at DESC LIMIT 1`).Scan(&gap); err != nil {
			t.Fatal(err)
		}
		return gap
	}
	makeDue := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE maintenance_domain_cursors SET next_due_at = clock_timestamp() WHERE domain = 'quota'`); err != nil {
			t.Fatal(err)
		}
	}

	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("first pass ran=%t err=%v", ran, err)
	}
	if got := task.seen(); len(got) != 1 || got[0] != 20 || gap() != time.Hour {
		t.Fatalf("first pass batches %v, next due %v after completion; want the live batch 20 and an hour", got, gap())
	}

	// The cadence changes while the job waits: its next due time moves now.
	live.set(Schedule{Domain: DomainQuota, Cadence: 2 * time.Minute, BatchSize: 7}, nil)
	if err := scheduler.rescheduleLive(ctx, false); err != nil {
		t.Fatal(err)
	}
	if gap() != 2*time.Minute {
		t.Fatalf("next due %v after completion, want the saved 2m", gap())
	}
	// The batch changes: the next pass uses it, and completes on the new cadence.
	makeDue()
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("second pass ran=%t err=%v", ran, err)
	}
	if got := task.seen(); len(got) != 2 || got[1] != 7 || gap() != 2*time.Minute {
		t.Fatalf("second pass batches %v, next due %v; want 7 and 2m", got, gap())
	}

	// An unreadable setting, or one that is not a valid schedule, leaves the
	// protocol schedule in force.
	for name, bad := range map[string]struct {
		schedule Schedule
		err      error
	}{
		"unreadable":     {Schedule{Domain: DomainQuota, Cadence: time.Minute, BatchSize: 3}, errors.New("settings unavailable")},
		"zero batch":     {Schedule{Domain: DomainQuota, Cadence: time.Minute, BatchSize: 0}, nil},
		"wrong domain":   {Schedule{Domain: DomainTransient, Cadence: time.Minute, BatchSize: 3}, nil},
		"zero cadence":   {Schedule{Domain: DomainQuota, Cadence: 0, BatchSize: 3}, nil},
		"unknown domain": {Schedule{Domain: "unknown", Cadence: time.Minute, BatchSize: 3}, nil},
	} {
		live.set(bad.schedule, bad.err)
		if got := scheduler.currentSchedule(ctx, DomainQuota); got != (Schedule{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}) {
			t.Errorf("%s: schedule = %+v, want the static protocol schedule", name, got)
		}
	}
}

// The running scheduler reads the saved cadence while it waits, with no restart:
// a job that would not be due for an hour runs again once its cadence is saved
// as short.
func TestRunningSchedulerPicksUpASavedCadenceWithoutRestart(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	pool := harness.ApplicationPool()
	task := &batchTask{domain: DomainQuota}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(Schedule{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}, nil)
	scheduler.WithLiveSchedules(live.source)
	scheduler.liveRecheck = 50 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- scheduler.Run(ctx) }()

	waitFor := func(count int) bool {
		deadline := time.Now().Add(20 * time.Second)
		for time.Now().Before(deadline) {
			if len(task.seen()) >= count {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return false
	}
	if !waitFor(1) {
		t.Fatal("the first pass never ran")
	}
	time.Sleep(500 * time.Millisecond)
	if got := len(task.seen()); got != 1 {
		t.Fatalf("passes on an hourly cadence = %d, want 1", got)
	}
	live.set(Schedule{Domain: DomainQuota, Cadence: 300 * time.Millisecond, BatchSize: 4}, nil)
	if !waitFor(2) {
		t.Fatal("a cadence saved while the scheduler waited never reached it")
	}
	if got := task.seen(); got[1] != 4 {
		t.Fatalf("the pass after the change used batch %d, want the saved 4", got[1])
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("scheduler stopped with %v", err)
	}
}

// newLiveQuotaScheduler is a scheduler whose one job is statically hourly and
// live on every two minutes.
func newLiveQuotaScheduler(t *testing.T) (*Scheduler, *liveValues, func(string, ...any)) {
	t.Helper()
	harness := startMaintenanceSchema(t)
	pool := harness.ApplicationPool()
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}}, []Task{&batchTask{domain: DomainQuota}})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(Schedule{Domain: DomainQuota, Cadence: 2 * time.Minute, BatchSize: 10}, nil)
	scheduler.WithLiveSchedules(live.source)
	return scheduler, live, func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(context.Background(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
}

func quotaDue(t *testing.T, scheduler *Scheduler) (nextDue, overdue time.Time) {
	t.Helper()
	if err := scheduler.pool.QueryRow(context.Background(), `SELECT next_due_at, overdue_at FROM maintenance_domain_cursors WHERE domain = 'quota'`).Scan(&nextDue, &overdue); err != nil {
		t.Fatal(err)
	}
	return nextDue, overdue
}

func TestFirstQuotaClaimUsesTheEffectiveCadenceForItsOverdueDeadline(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		lookupErr error
		want      time.Duration
	}{
		{name: "saved", want: 2 * time.Minute},
		{name: "unreadable", lookupErr: errors.New("settings unavailable"), want: time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scheduler, live, _ := newLiveQuotaScheduler(t)
			live.set(Schedule{Domain: DomainQuota, Cadence: 2 * time.Minute, BatchSize: 10}, tc.lookupErr)
			ctx := context.Background()
			var before time.Time
			if err := scheduler.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
				t.Fatal(err)
			}

			if _, claimed, err := scheduler.claim(ctx, DomainQuota, scheduler.tasks[DomainQuota]); err != nil || !claimed {
				t.Fatalf("first quota pass claimed=%t err=%v; want immediately due", claimed, err)
			}
			var after, nextDue, overdue time.Time
			if err := scheduler.pool.QueryRow(ctx, `SELECT clock_timestamp(), next_due_at, overdue_at
FROM maintenance_domain_cursors WHERE domain = 'quota'`).Scan(&after, &nextDue, &overdue); err != nil {
				t.Fatal(err)
			}
			if nextDue.Before(before) || nextDue.After(after) {
				t.Fatalf("first quota pass due at %v, want database time between %v and %v", nextDue, before, after)
			}
			if got := overdue.Sub(nextDue); got != tc.want {
				t.Fatalf("first quota overdue interval = %v, want %v", got, tc.want)
			}
		})
	}
}

// A saved cadence moves only a waiting job. The due time of a run that another
// scheduler holds, or that failed and waits for its retry, stays where it is:
// moving it would hold the recovery or the retry back by the new cadence.
func TestALiveCadenceLeavesALeasedOrFailedRunAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, lease := range map[string]bool{"leased": true, "failed": false} {
		t.Run(name, func(t *testing.T) {
			scheduler, live, exec := newLiveQuotaScheduler(t)
			if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
				t.Fatalf("first pass ran=%t err=%v", ran, err)
			}
			runID, due := uuid.New(), time.Now().UTC().Truncate(time.Second)
			if lease {
				exec(`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at) VALUES ($1, 'quota', $2)`, runID, due)
				exec(`UPDATE maintenance_domain_cursors SET run_id = $1, lease_owner = $2, lease_expires_at = clock_timestamp() + interval '1 hour', next_due_at = $3, overdue_at = $3::timestamptz + interval '1 hour' WHERE domain = 'quota'`, runID, uuid.New(), due)
			} else {
				exec(`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, last_failure_class, last_failed_at) VALUES ($1, 'quota', $2, 'task-failed', clock_timestamp())`, runID, due)
				exec(`UPDATE maintenance_domain_cursors SET run_id = $1, next_due_at = $2, overdue_at = $2::timestamptz + interval '1 hour' WHERE domain = 'quota'`, runID, due)
			}
			live.set(Schedule{Domain: DomainQuota, Cadence: 6 * time.Hour, BatchSize: 10}, nil)
			if err := scheduler.rescheduleLive(ctx, false); err != nil {
				t.Fatal(err)
			}
			if next, overdue := quotaDue(t, scheduler); !next.Equal(due) || !overdue.Equal(due.Add(time.Hour)) {
				t.Fatalf("due %v, overdue %v after the cadence changed; want %v and an hour later, untouched", next, overdue, due)
			}
			// The same job waiting between runs does move.
			exec(`UPDATE maintenance_domain_cursors SET run_id = NULL, lease_owner = NULL, lease_expires_at = NULL WHERE domain = 'quota'`)
			if err := scheduler.rescheduleLive(ctx, false); err != nil {
				t.Fatal(err)
			}
			if next, overdue := quotaDue(t, scheduler); !next.After(due.Add(5*time.Hour)) || overdue.Sub(next) != 6*time.Hour {
				t.Fatalf("waiting job due %v, overdue %v; want six hours after its last completion and six more", next, overdue)
			}
		})
	}
}

// A setting that cannot be read moves no due time, not even to the protocol
// cadence, and a value that came with the error is not used.
func TestAnUnreadableLiveCadenceLeavesTheDueTimeAlone(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	scheduler, live, _ := newLiveQuotaScheduler(t)
	if ran, err := scheduler.RunOnce(ctx); err != nil || !ran {
		t.Fatalf("first pass ran=%t err=%v", ran, err)
	}
	before, _ := quotaDue(t, scheduler)
	live.set(Schedule{Domain: DomainQuota, Cadence: 3 * time.Hour, BatchSize: 10}, errors.New("settings unavailable"))
	if err := scheduler.rescheduleLive(ctx, false); err != nil {
		t.Fatal(err)
	}
	if after, _ := quotaDue(t, scheduler); !after.Equal(before) {
		t.Fatalf("due time moved from %v to %v on an unreadable setting", before, after)
	}
}

// The due time follows the latest of many completed runs, found by walking an
// index on the domain's runs back from its end rather than by reading them all.
// More than one index of the table serves; which one is the planner's choice.
func TestTheLiveRescheduleReadsTheLatestCompletionFromItsIndex(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startMaintenanceSchema(t)
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at, completed_at)
SELECT gen_random_uuid(), domain, at, at + interval '10 seconds' FROM unnest(ARRAY['quota', 'transient']) AS domain, generate_series(timestamptz '2026-01-01 00:00Z', timestamptz '2026-01-20 00:00Z', interval '5 minutes') AS at`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at) VALUES ('quota', timestamptz '2026-02-01 00:00Z', timestamptz '2026-03-01 00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.MigrationPool().Exec(ctx, `ANALYZE maintenance_domain_runs`); err != nil {
		t.Fatal(err)
	}
	// The statement is read off the wire, so the plan is the one that ran.
	capture := &rescheduleCapture{}
	config := pool.Config().Copy()
	config.ConnConfig.Tracer = capture
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	scheduler, err := NewScheduler(traced, time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}}, []Task{&batchTask{domain: DomainQuota}})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(Schedule{Domain: DomainQuota, Cadence: 2 * time.Minute, BatchSize: 10}, nil)
	if err := scheduler.WithLiveSchedules(live.source).rescheduleLive(ctx, false); err != nil {
		t.Fatal(err)
	}
	statement := capture.statement()
	if statement == "" {
		t.Fatal("the reschedule sent no statement")
	}
	if name := dbquery.Lookup(statement).Name; name == "unknown" {
		t.Fatal("query telemetry has no name for the reschedule")
	}
	rows, err := pool.Query(ctx, `EXPLAIN `+statement, string(DomainQuota), 120.0, 240.0)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if rows.Err() != nil {
		t.Fatal(rows.Err())
	}
	plan := strings.Join(lines, "\n")
	if !strings.Contains(plan, "Limit") || !regexp.MustCompile(`Index Scan (Backward )?using maintenance_domain_runs_(latest_completed_idx|latest_idx|domain_scheduled_at_key)`).MatchString(plan) || strings.Contains(plan, "Aggregate") || strings.Contains(plan, "Seq Scan on maintenance_domain_runs") {
		t.Fatalf("reschedule plan does not stop at the latest row of an index on the runs:\n%s", plan)
	}
	if next, _ := quotaDue(t, scheduler); !next.Equal(time.Date(2026, 1, 20, 0, 2, 10, 0, time.UTC)) {
		t.Fatalf("due %v, want two minutes after the latest completion", next)
	}
}

// rescheduleCapture keeps the reschedule statement its pool sent.
type rescheduleCapture struct {
	mu  sync.Mutex
	sql string
}

func (capture *rescheduleCapture) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "UPDATE maintenance_domain_cursors") {
		capture.mu.Lock()
		defer capture.mu.Unlock()
		capture.sql = data.SQL
	}
	return ctx
}

func (*rescheduleCapture) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (capture *rescheduleCapture) statement() string {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.sql
}

// A reschedule the database refuses is a store failure like any other: it is
// retried a bounded number of times and then ends the scheduler for
// supervision, never swallowed. Every other step of the loop works here.
func TestARefusedLiveRescheduleEndsTheSchedulerAfterBoundedRetries(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}}, []Task{&batchTask{domain: DomainQuota}})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(Schedule{Domain: DomainQuota, Cadence: 2 * time.Minute, BatchSize: 10}, nil)
	scheduler.WithLiveSchedules(live.source)
	if ran, err := scheduler.RunOnce(context.Background()); err != nil || !ran {
		t.Fatalf("first pass ran=%t err=%v", ran, err)
	}
	live.set(Schedule{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}, nil)
	for _, statement := range []string{
		`CREATE FUNCTION refuse_reschedule() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`,
		`CREATE TRIGGER refuse_reschedule BEFORE UPDATE OF next_due_at ON maintenance_domain_cursors FOR EACH ROW EXECUTE FUNCTION refuse_reschedule()`,
	} {
		if _, err := harness.AdminPool().Exec(context.Background(), statement); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	scheduler.liveRecheck = 10 * time.Millisecond
	waits := 0
	err = scheduler.run(ctx, func(context.Context, time.Duration) bool {
		waits++
		return true
	})
	if !errors.Is(err, ErrUnavailable) || waits != maximumConsecutiveFailures {
		t.Fatalf("run = %v after %d waits; want ErrUnavailable after %d", err, waits, maximumConsecutiveFailures)
	}
}

// A failing job is retried no later than its saved cadence, not the protocol's.
func TestAFailingJobIsRetriedWithinItsSavedCadence(t *testing.T) {
	t.Parallel()
	harness := startMaintenanceSchema(t)
	task := &failingBatchTask{}
	scheduler, err := NewScheduler(harness.ApplicationPool(), time.Minute, []Schedule{{Domain: DomainQuota, Cadence: time.Hour, BatchSize: 10}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(Schedule{Domain: DomainQuota, Cadence: 200 * time.Millisecond, BatchSize: 10}, nil)
	scheduler.WithLiveSchedules(live.source)
	scheduler.failureBackoffBase = time.Hour
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- scheduler.Run(ctx) }()
	for ctx.Err() == nil && task.runs() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("scheduler stopped with %v", err)
	}
	if task.runs() < 2 {
		t.Fatal("a failing job on a short saved cadence waited for the protocol cadence")
	}
}

// failingBatchTask fails every pass and counts them.
type failingBatchTask struct {
	mu    sync.Mutex
	count int
}

func (*failingBatchTask) Domain() Domain { return DomainQuota }

func (task *failingBatchTask) Run(context.Context, string, int) error {
	task.mu.Lock()
	defer task.mu.Unlock()
	task.count++
	return errors.New("task failed")
}

func (task *failingBatchTask) runs() int {
	task.mu.Lock()
	defer task.mu.Unlock()
	return task.count
}

// A due job another scheduler holds turns the loop without a wait. The turns
// must not each read the settings.
func TestTheRunLoopReadsTheLiveSchedulesOncePerRecheckHoweverOftenItTurns(t *testing.T) {
	t.Parallel()
	scheduler, live, exec := newLiveQuotaScheduler(t)
	var mu sync.Mutex
	reads, turns := 0, 0
	scheduler.WithLiveSchedules(func(ctx context.Context, domain Domain) (Schedule, bool, error) {
		mu.Lock()
		reads++
		mu.Unlock()
		return live.source(ctx, domain)
	})
	scheduler.wakeOverride = func(context.Context) (time.Time, time.Time, error) {
		mu.Lock()
		turns++
		mu.Unlock()
		now := time.Now()
		return now, now, nil
	}
	runID := uuid.New()
	exec(`INSERT INTO maintenance_domain_runs (run_id, domain, scheduled_at) VALUES ($1, 'quota', clock_timestamp())`, runID)
	exec(`INSERT INTO maintenance_domain_cursors (domain, next_due_at, overdue_at, run_id, lease_owner, lease_expires_at) VALUES ('quota', clock_timestamp(), clock_timestamp() + interval '1 hour', $1, $2, clock_timestamp() + interval '1 hour')`, runID, uuid.New())

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- scheduler.Run(ctx) }()
	counts := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return reads, turns
	}
	for {
		if _, turned := counts(); turned >= 20 || ctx.Err() != nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("scheduler stopped with %v", err)
	}
	if read, turned := counts(); turned < 20 || read != 1 {
		t.Fatalf("settings read %d times over %d turns, want once", read, turned)
	}
}

// Work that keeps waking the scheduler does not put the recheck off: the wait
// ends when the recheck is due, not a whole interval after the last wake.
func TestAWakeBetweenRechecksDoesNotDelayTheNextOne(t *testing.T) {
	t.Parallel()
	scheduler, live, _ := newLiveQuotaScheduler(t)
	var mu sync.Mutex
	var reads []time.Time
	scheduler.WithLiveSchedules(func(ctx context.Context, domain Domain) (Schedule, bool, error) {
		mu.Lock()
		reads = append(reads, time.Now())
		mu.Unlock()
		return live.source(ctx, domain)
	})
	scheduler.liveRecheck = 4 * time.Second
	if ran, err := scheduler.RunOnce(context.Background()); err != nil || !ran {
		t.Fatalf("first pass ran=%t err=%v", ran, err)
	}
	mu.Lock()
	reads = nil
	mu.Unlock()
	// One wake most of the way to the recheck, then nothing due for an hour.
	woken := false
	scheduler.wakeOverride = func(context.Context) (time.Time, time.Time, error) {
		now := time.Now()
		if !woken {
			woken = true
			return now.Add(3500 * time.Millisecond), now, nil
		}
		return now.Add(time.Hour), now, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- scheduler.Run(ctx) }()
	for ctx.Err() == nil {
		mu.Lock()
		enough := len(reads) >= 2
		mu.Unlock()
		if enough {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("scheduler stopped with %v", err)
	}
	if len(reads) < 2 || reads[1].Sub(reads[0]) > 6*time.Second {
		t.Fatalf("settings read at %v, want again four seconds after the first", reads)
	}
}
