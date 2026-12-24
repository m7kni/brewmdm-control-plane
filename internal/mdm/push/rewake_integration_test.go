package push

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"io/fs"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPostgresRewakeLostInFlightResponse(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	before := dispatchClock(t, f.h)
	f.dispatch(true)
	after := dispatchClock(t, f.h)
	// Connect committed the command in flight, but the device lost the reply.
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	if err := f.sweeper.Sweep(t.Context(), f.h.ApplicationPool()); err != nil {
		t.Fatal(err)
	}
	f.dispatch(false)
	f.sweep(before.Add(time.Hour - time.Microsecond))
	f.dispatch(false)
	f.sweep(after.Add(time.Hour))
	f.dispatch(true)
	f.dispatch(false)
	if got := f.calls.Load(); got != 2 {
		t.Fatalf("accepted pushes = %d, want initial push and exactly one slow wake", got)
	}
	// The wake must not replay any queue mutation. Only the real Connect may
	// serve the original command again and settle its effect on acknowledgement.
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	f.poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: "lost-reply"}, "")
	f.sweep(after.Add(8 * time.Hour))
	f.dispatch(false)
}

func TestPostgresRewakeQueuedBackoffAndExpiry(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	for attempt, delay := range []time.Duration{1, 2, 4, 8, 16, 24, 24} {
		acceptedAt, due := f.deadline()
		if got, want := due.Sub(acceptedAt), delay*time.Hour; got != want {
			t.Fatalf("delay %d = %v, want %v", attempt, got, want)
		}
		f.sweep(due.Add(-time.Microsecond))
		f.dispatch(false)
		f.sweep(due)
		f.dispatch(true)
		if got, want := f.calls.Load(), int32(attempt+2); got != want {
			t.Fatalf("after delay %d, sender calls=%d, want %d", attempt, got, want)
		}
	}
	// Expire it after the sweep has decided it is still live, before a worker
	// can take the wake. Expiry must not rely on the command parking job.
	_, due := f.deadline()
	f.sweep(due)
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_commands SET expires_at=clock_timestamp() WHERE command_uuid='lost-reply'`); err != nil {
		t.Fatal(err)
	}
	f.dispatch(true) // the stale work is removed without invoking the sender
	f.sweep(due.Add(48 * time.Hour))
	f.dispatch(false)
	if got := f.calls.Load(); got != 8 {
		t.Fatalf("expired command caused a push (sender calls=%d, want 8)", got)
	}
}

func TestPostgresRewakeDoesNotReviveNotNowHead(t *testing.T) {
	t.Parallel()
	for _, promotion := range []bool{false, true} {
		name := "notnow-before-sweep"
		if promotion {
			name = "notnow-after-sweep"
		}
		t.Run(name, func(t *testing.T) {
			f := newRewakeFixture(t)
			// Unanswered work behind a deferred head cannot justify a push
			// that would only put the same deferred command on the wire again.
			dispatchEnqueue(t, f.h, f.id, "waiting-behind-notnow")
			dispatchDue(t, f.h)
			f.dispatch(true)
			_, due := f.deadline()
			// Keep the trailing command live at the sweep's clock as well.
			if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_commands SET expires_at=$1 WHERE command_uuid='waiting-behind-notnow'`, due.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
			if promotion {
				f.sweep(due)
				f.assertWakes(1)
			}
			reply, err := f.queue.ReportAndNext(t.Context(), f.id, mdmcommand.Result{Status: "NotNow", CommandUUID: "lost-reply"})
			if err != nil || !reply.EndSession {
				t.Fatalf("NotNow reply ended session=%v error=%v", reply.EndSession, err)
			}
			f.sweep(due)
			f.assertWakes(0)
			f.dispatch(false)
			if got := f.calls.Load(); got != 1 {
				t.Fatalf("deferred command caused a push (sender calls=%d, want 1)", got)
			}
		})
	}
}

func TestPostgresRewakeKeepsCampaignBehindNotNow(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	dispatchEnqueue(t, f.h, f.id, "covered-successor")
	dispatchDue(t, f.h)
	f.dispatch(true)
	_, due := f.deadline()
	f.setExpiry("covered-successor", due.Add(8*time.Hour))
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	f.notNow()
	f.sweep(due)
	f.assertWakes(0)

	// The first command no longer blocks the live head. There was no new
	// enqueue or acceptance, and the expiry itself does not schedule a wake.
	f.setExpiry("lost-reply", dispatchClock(t, f.h))
	f.sweep(due)
	f.assertWakes(1)
	f.dispatch(true)
	f.sweep(due)
	f.dispatch(false)
	f.poll(mdmcommand.Result{Status: "Idle"}, "covered-successor")
	f.poll(mdmcommand.Result{Status: "Acknowledged", CommandUUID: "covered-successor"}, "")
	_, next := f.deadline()
	f.sweep(next)
	f.assertNoCampaign()
	if got := f.calls.Load(); got != 2 {
		t.Fatalf("sender calls = %d, want initial push and one successor wake", got)
	}
}

func TestPostgresRewakeNotNowFollowsCurrentAttempt(t *testing.T) {
	t.Parallel()
	for _, renewed := range []bool{false, true} {
		name := "prior-attempt"
		if renewed {
			name = "current-attempt"
		}
		t.Run(name, func(t *testing.T) {
			f := newRewakeFixture(t)
			f.dispatch(true)
			_, due := f.deadline()
			f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
			f.notNow()
			f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
			var status, state string
			var attempts int
			if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT q.state,q.attempts,r.status FROM mdm_enrolment_queue q
JOIN mdm_command_results r ON r.queue_id=q.id WHERE q.enrolment_id=$1`, f.id).Scan(&state, &attempts, &status); err != nil {
				t.Fatal(err)
			}
			if state != "in_flight" || attempts != 2 || status != "NotNow" {
				t.Fatalf("re-offer state=%s attempts=%d latest=%s", state, attempts, status)
			}
			if renewed {
				f.notNow()
			}
			f.sweep(due)
			f.dispatch(!renewed)
			f.dispatch(false)
			if renewed {
				f.setExpiry("lost-reply", dispatchClock(t, f.h))
				f.sweep(due)
				f.assertNoCampaign()
			}
		})
	}
}

func TestPostgresRewakeBoundsWalkPastBlockedAndLockedBacklog(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	ctx := t.Context()
	pool := f.h.ApplicationPool()
	// Two full pages at one deadline, ordered by enrolment ID. One page
	// already has ordinary wakes; the other is locked by another transaction.
	const seed = `WITH devices AS (
 INSERT INTO mdm_devices(device_channel_id)
 SELECT 'rewake-backlog-'||lpad(n::text,6,'0') FROM generate_series(1,$2::int*2) n RETURNING device_channel_id
), enrolments AS (
 INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type)
 SELECT ('00000000-0000-0000-0000-'||lpad(right(device_channel_id,6),12,'0'))::uuid,device_channel_id,device_channel_id,'device'
 FROM devices RETURNING id
)
INSERT INTO mdm_push_rewakes(enrolment_id,accepted_at,due_at,delay_hours)
SELECT id,$1::timestamptz-interval '2 hours',$1::timestamptz-interval '1 hour',1 FROM enrolments`
	if _, err := pool.Exec(ctx, seed, due, rewakeBatch); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_push_dispatch(enrolment_id,due_at)
SELECT enrolment_id,$1 FROM mdm_push_rewakes WHERE enrolment_id<>$2 ORDER BY enrolment_id LIMIT $3`, due.Add(48*time.Hour), f.id, rewakeBatch); err != nil {
		t.Fatal(err)
	}
	locked, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locked.Rollback(ctx) }()
	sweep := func() {
		t.Helper()
		sweepCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if err := f.sweeper.sweep(sweepCtx, pool, due); err != nil {
			t.Fatal(err)
		}
	}
	if tag, err := locked.Exec(ctx, `SELECT e.id FROM mdm_enrolments e JOIN mdm_push_rewakes r ON r.enrolment_id=e.id
WHERE e.id<>$1 AND NOT EXISTS(SELECT 1 FROM mdm_push_dispatch w WHERE w.enrolment_id=e.id) FOR NO KEY UPDATE OF e`, f.id); err != nil || tag.RowsAffected() != rewakeBatch {
		t.Fatalf("lock backlog: rows=%d error=%v", tag.RowsAffected(), err)
	}
	sweep()
	f.assertWakes(0)
	sweep()
	f.assertWakes(0)
	sweep()
	f.assertWakes(1)
	f.dispatch(true)
	f.dispatch(false)
	if got := f.calls.Load(); got != 2 {
		t.Fatalf("sender calls = %d, want initial push and exactly one follow-up", got)
	}
	if err := locked.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	// After wrapping, the formerly locked page is checked and its empty
	// campaigns are retired. The page with dispatch rows is left alone.
	sweep()
	sweep()
	var remaining int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_push_rewakes WHERE enrolment_id<>$1`, f.id).Scan(&remaining); err != nil || remaining != rewakeBatch {
		t.Fatalf("remaining backlog = %d, want one blocked page (%d): %v", remaining, rewakeBatch, err)
	}
}

func TestPostgresRewakeCoalescesWithNewEnqueue(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	f.sweep(due)
	f.dispatch(true) // first follow-up advances the delay to two hours
	_, due = f.deadline()
	f.sweep(due)
	f.assertWakes(1)
	dispatchEnqueue(t, f.h, f.id, "new-command")
	f.assertWakes(1)
	f.dispatch(true) // independently authored work uses the existing due wake
	acceptedAt, next := f.deadline()
	if next.Sub(acceptedAt) != time.Hour {
		t.Fatalf("ordinary push did not reset the slow cadence: delay=%v", next.Sub(acceptedAt))
	}
	f.dispatch(false)
}

func TestPostgresRewakeCoalescesConcurrentSweeps(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
	_, due := f.deadline()
	var results [8]error
	var workers sync.WaitGroup
	for i := range results {
		workers.Go(func() {
			var sweeper RewakeSweeper
			results[i] = sweeper.sweep(t.Context(), f.h.ApplicationPool(), due)
		})
	}
	workers.Wait()
	for _, err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	f.assertWakes(1)
	f.dispatch(true)
	f.dispatch(false)
	if got := f.calls.Load(); got != 2 {
		t.Fatalf("accepted pushes=%d, want 1 original and 1 follow-up", got)
	}
}

func TestPostgresRewakeSerializesWithPoll(t *testing.T) {
	t.Parallel()
	for _, when := range []string{"before-sweep", "after-sweep"} {
		t.Run(when, func(t *testing.T) {
			f := newRewakeFixture(t)
			f.dispatch(true)
			f.poll(mdmcommand.Result{Status: "Idle"}, "lost-reply")
			_, due := f.deadline()
			promoted := when == "after-sweep"
			if promoted {
				f.sweep(due)
				f.assertWakes(1)
			}
			assertRewakeWhilePollHoldsEnrolment(t, f, due)
			if promoted {
				f.dispatch(true) // retire the promoted wake without a send
			}
			f.sweep(due.Add(24 * time.Hour))
			f.dispatch(false)
			if got := f.calls.Load(); got != 1 {
				t.Fatalf("completed command caused a push (sender calls=%d, want 1)", got)
			}
		})
	}
}

func assertRewakeWhilePollHoldsEnrolment(t *testing.T, f *rewakeFixture, due time.Time) {
	t.Helper()
	// Acknowledgement has written terminal state but not committed. Neither
	// producer nor sender may act on the old visible queue state.
	entered, release := make(chan struct{}), make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	defer unblock()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), func(ctx context.Context, _ pgx.Tx, _ *mdm.TargetMutationScope, _ uuid.UUID, _ mdmcommand.Result) error {
		close(entered)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	done := make(chan error, 1)
	go func() {
		_, err := queue.ReportAndNext(ctx, f.id, mdmcommand.Result{Status: "Acknowledged", CommandUUID: "lost-reply"})
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("acknowledgement stopped before custody observer: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := f.sweeper.sweep(ctx, f.h.ApplicationPool(), due); err != nil {
		t.Fatalf("sweep raced an uncommitted poll: %v", err)
	}
	if worked, err := f.d.RunNext(ctx); err != nil || worked {
		t.Fatalf("dispatch raced an uncommitted poll: worked=%v error=%v", worked, err)
	}
	unblock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestPostgresRewakeStopsAfterTransportExhaustion(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	f.sweep(due)
	f.d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		f.calls.Add(1)
		return OutcomeRetry, errors.New("synthetic APNs failure")
	}
	for range 7 {
		dispatchDue(t, f.h)
		f.dispatch(true)
		f.assertWakes(1)
	}
	dispatchDue(t, f.h)
	f.dispatch(true)
	f.assertWakes(0)
	f.sweep(due.Add(48 * time.Hour))
	f.dispatch(false)
	if got := f.calls.Load(); got != 9 {
		t.Fatalf("sender calls=%d, want 1 accepted and 8 failed", got)
	}
}

type rewakeFixture struct {
	t       *testing.T
	h       *testdb.Harness
	d       *PostgresDispatcher
	queue   *mdmcommand.PostgresQueue
	id      uuid.UUID
	calls   atomic.Int32
	sweeper RewakeSweeper
}

func pushDispatchSchema(t *testing.T) appschema.Source {
	t.Helper()
	dir := os.DirFS("../../../db/schema")
	names, err := fs.Glob(dir, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		data, err := fs.ReadFile(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.BuildSQLOnly(files)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

func newRewakeFixture(t *testing.T) *rewakeFixture {
	t.Helper()
	h := testdb.StartWithSchema(t, pushDispatchSchema(t))
	pool := h.ApplicationPool()
	id := seedPushEnrolment(t.Context(), t, h, "slow-wake-device", time.Now().UTC())
	seedPushCertificate(t.Context(), t, pool, time.Now().UTC().Add(time.Hour))
	recorder, err := NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewPostgresDispatcher(pool, recorder, dispatchTestCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	f := &rewakeFixture{t: t, h: h, d: d, queue: mdmcommand.NewPostgresQueue(pool), id: id}
	d.send = func(context.Context, dispatchClaim, *PostgresOutcomeRecorder) (Outcome, error) {
		f.calls.Add(1)
		return OutcomeDelivered, nil
	}
	if err := f.queue.Enqueue(t.Context(), commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: "lost-reply", RequestType: "DeviceInformation", Raw: []byte("synthetic-command"), ExpiresAt: time.Now().Add(7 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	dispatchDue(t, h)
	return f
}

func (f *rewakeFixture) deadline() (acceptedAt, due time.Time) {
	f.t.Helper()
	if err := f.h.ApplicationPool().QueryRow(f.t.Context(), `SELECT accepted_at,due_at FROM mdm_push_rewakes WHERE enrolment_id=$1`, f.id).Scan(&acceptedAt, &due); err != nil {
		f.t.Fatal(err)
	}
	return acceptedAt, due
}

func (f *rewakeFixture) setExpiry(commandUUID string, expiresAt time.Time) {
	f.t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.t.Context(), `UPDATE mdm_commands SET expires_at=$2 WHERE command_uuid=$1`, commandUUID, expiresAt); err != nil {
		f.t.Fatal(err)
	}
}

func (f *rewakeFixture) notNow() {
	f.t.Helper()
	reply, err := f.queue.ReportAndNext(f.t.Context(), f.id, mdmcommand.Result{Status: "NotNow", CommandUUID: "lost-reply"})
	if err != nil || !reply.EndSession {
		f.t.Fatalf("NotNow reply ended session=%v error=%v", reply.EndSession, err)
	}
}

func (f *rewakeFixture) assertNoCampaign() {
	f.t.Helper()
	var got int
	if err := f.h.ApplicationPool().QueryRow(f.t.Context(), `SELECT count(*) FROM mdm_push_rewakes WHERE enrolment_id=$1`, f.id).Scan(&got); err != nil || got != 0 {
		f.t.Fatalf("remaining campaigns = %d, want 0: %v", got, err)
	}
}

func (f *rewakeFixture) assertWakes(want int) {
	f.t.Helper()
	var got int
	if err := f.h.ApplicationPool().QueryRow(f.t.Context(), `SELECT count(*) FROM mdm_push_dispatch WHERE enrolment_id=$1`, f.id).Scan(&got); err != nil || got != want {
		f.t.Fatalf("queued wakes=%d, want %d: %v", got, want, err)
	}
}

func (f *rewakeFixture) dispatch(want bool) {
	f.t.Helper()
	if got, err := f.d.RunNext(f.t.Context()); err != nil || got != want {
		f.t.Fatalf("dispatcher worked=%v, want %v: %v (sender calls=%d)", got, want, err, f.calls.Load())
	}
}

func (f *rewakeFixture) poll(result mdmcommand.Result, want string) {
	f.t.Helper()
	reply, err := f.queue.ReportAndNext(f.t.Context(), f.id, result)
	if err != nil {
		f.t.Fatal(err)
	}
	if (reply.Command == nil && want != "") || (reply.Command != nil && reply.Command.UUID != want) {
		f.t.Fatalf("poll command=%v, want %q", reply.Command, want)
	}
}

func (f *rewakeFixture) sweep(now time.Time) {
	f.t.Helper()
	if err := f.sweeper.sweep(f.t.Context(), f.h.ApplicationPool(), now); err != nil {
		f.t.Fatal(err)
	}
}

func TestPostgresRewakeContinuesPastFailedTarget(t *testing.T) {
	t.Parallel()
	f := newRewakeFixture(t)
	f.dispatch(true)
	_, due := f.deadline()
	ctx := t.Context()
	// An earlier disabled target needs a deletion, which fails. The later,
	// healthy target still needs its ordinary wake in this pass.
	if _, err := f.h.MigrationPool().Exec(ctx, `WITH device AS (
	INSERT INTO mdm_devices(device_channel_id) VALUES('disabled') RETURNING device_channel_id
	), enrolment AS (
	INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled)
	SELECT gen_random_uuid(),device_channel_id,device_channel_id,'device',false FROM device RETURNING id
	) INSERT INTO mdm_push_rewakes(enrolment_id,accepted_at,due_at,delay_hours)
	SELECT id,$1::timestamptz-interval '2 hours',$1::timestamptz-interval '1 hour',1 FROM enrolment`, due); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(ctx, `CREATE FUNCTION fail_rewake_drop() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'injected failure'; END $$;
	CREATE TRIGGER fail_rewake_drop BEFORE DELETE ON mdm_push_rewakes FOR EACH ROW EXECUTE FUNCTION fail_rewake_drop()`); err != nil {
		t.Fatal(err)
	}
	if err := f.sweeper.sweep(ctx, f.h.ApplicationPool(), due); err == nil {
		t.Fatal("missing failed re-wake")
	}
	f.assertWakes(1)
}
