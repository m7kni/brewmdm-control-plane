package outbox_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func TestDrainerEmptyDatabaseLoopIsIdleWithoutTransactionFailure(t *testing.T) {
	t.Parallel()
	var logs bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
	harness := startOutboxSchema(t)
	runCtx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	ticks := 0
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Millisecond,
		Prepare: func(context.Context) (bool, error) {
			ticks++
			if ticks == 2 {
				cancel()
			}
			return false, nil
		},
	}, &recordingDispatcher{}, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}

	if err := drainer.Run(runCtx); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if ticks != 2 {
		t.Fatalf("empty drainer ticks = %d, want 2", ticks)
	}
	if strings.Contains(logs.String(), `"level":"ERROR"`) {
		var record map[string]any
		if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
			t.Fatalf("decode error log %q: %v", logs.String(), err)
		}
		t.Fatalf("empty outbox tick logged transaction failure: %#v", record)
	}
}

func TestOutboxEnqueueRollsBackAndLeaseCompletionIsFenced(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	entry, err := outbox.AuditEventRecorded("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("AuditEventRecorded() error = %v", err)
	}
	store := outbox.NewPostgresStore()

	wantRollback := errors.New("rollback outbox")
	err = storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		if err := store.Enqueue(ctx, tx, entry); err != nil {
			return err
		}
		return wantRollback
	})
	if !errors.Is(err, wantRollback) {
		t.Fatalf("rollback transaction error = %v", err)
	}
	var count int
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT count(*) FROM outbox_events").Scan(&count); err != nil {
		t.Fatalf("count outbox rows: %v", err)
	}
	if count != 0 {
		t.Fatalf("rolled back outbox row persisted: %d", count)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.Enqueue(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("enqueue event: %v", err)
	}
	var claimed outbox.Claim
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		var claimErr error
		claimed, claimErr = store.Claim(ctx, tx, time.Minute)
		return claimErr
	}); err != nil {
		t.Fatalf("claim event: %v", err)
	}
	if claimed.ID == "" || claimed.Generation == 0 {
		t.Fatalf("Claim() = %#v, want fenced lease", claimed)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.MarkDelivered(ctx, tx, claimed.ID, claimed.Generation+1)
	}); !errors.Is(err, outbox.ErrLeaseLost) {
		t.Fatalf("stale MarkDelivered() error = %v, want lease-lost", err)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.MarkDelivered(ctx, tx, claimed.ID, claimed.Generation)
	}); err != nil {
		t.Fatalf("MarkDelivered() error = %v", err)
	}
}

func TestOutboxConcurrentClaimsHaveOneWinnerAndExpiredLeaseCanBeReclaimed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	entry, err := outbox.AuditEventRecorded("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("AuditEventRecorded() error = %v", err)
	}
	store := outbox.NewPostgresStore()
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.Enqueue(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("enqueue event: %v", err)
	}

	type outcome struct {
		claim outbox.Claim
		err   error
	}
	start := make(chan struct{})
	results := make(chan outcome, 2)
	var workers sync.WaitGroup
	for range 2 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			<-start
			var claim outbox.Claim
			err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
				var claimErr error
				claim, claimErr = store.Claim(ctx, tx, time.Minute)
				return claimErr
			})
			results <- outcome{claim: claim, err: err}
		}()
	}
	close(start)
	workers.Wait()
	close(results)

	var first outbox.Claim
	for result := range results {
		if result.err == nil {
			if first.ID != "" {
				t.Fatal("two concurrent claims both succeeded")
			}
			first = result.claim
			continue
		}
		if !errors.Is(result.err, outbox.ErrNoEvent) {
			t.Fatalf("concurrent Claim() error = %v, want no event", result.err)
		}
	}
	if first.ID == "" || first.Generation != 1 {
		t.Fatalf("first concurrent claim = %#v, want initial lease", first)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE outbox_events SET lease_until = clock_timestamp() - interval '1 second' WHERE id = $1`, first.ID)
		return err
	}); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	var reclaimed outbox.Claim
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		var claimErr error
		reclaimed, claimErr = store.Claim(ctx, tx, time.Minute)
		return claimErr
	}); err != nil {
		t.Fatalf("reclaim expired lease: %v", err)
	}
	if reclaimed.ID != first.ID || reclaimed.Generation != first.Generation+1 {
		t.Fatalf("reclaimed claim = %#v, want generation after %#v", reclaimed, first)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.MarkDelivered(ctx, tx, first.ID, first.Generation)
	}); !errors.Is(err, outbox.ErrLeaseLost) {
		t.Fatalf("old lease MarkDelivered() error = %v, want lease lost", err)
	}
}

func TestOutboxCompletionChecksExpiryAfterWaitingForTheRow(t *testing.T) {
	t.Parallel()
	store := outbox.NewPostgresStore()
	for _, action := range []string{"deliver", "retry", "dead letter"} {
		t.Run(action, func(t *testing.T) {
			pool := startOutboxSchema(t).ApplicationPool()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			enqueueReportDigest(ctx, t, pool)
			var claim outbox.Claim
			if err := storepkgWithTx(ctx, pool, func(tx pgx.Tx) error {
				var err error
				claim, err = store.Claim(ctx, tx, time.Minute)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(context.Background()) }()
			if _, err := holder.Exec(ctx, `SELECT id FROM outbox_events WHERE id=$1 FOR UPDATE`, claim.ID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				done <- storepkgWithTx(ctx, pool, func(tx pgx.Tx) error {
					switch action {
					case "deliver":
						return store.MarkDelivered(ctx, tx, claim.ID, claim.Generation)
					case "retry":
						return store.ScheduleRetry(ctx, tx, claim.ID, claim.Generation, 1)
					default:
						return store.MarkDeadLetter(ctx, tx, claim.ID, claim.Generation)
					}
				})
			}()
			// Expire the lease between the worker's first attempt to lock
			// the row and the point where it actually gets the lock.
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for {
				var waiting bool
				if err := holder.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_locks
WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("worker finished before taking the lock: %v", err)
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-ticker.C:
				}
			}
			if _, err := holder.Exec(ctx, `UPDATE outbox_events SET lease_until=clock_timestamp() WHERE id=$1`, claim.ID); err != nil {
				t.Fatal(err)
			}
			if err := holder.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, outbox.ErrLeaseLost) {
				t.Fatalf("completion after lease expiry = %v, want lease lost", err)
			}
		})
	}
}

func TestReportDigestLeaseReplayReusesIdempotencyKey(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueReportDigest(ctx, t, harness.ApplicationPool())
	store := outbox.NewPostgresStore()

	var first outbox.Claim
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		var claimErr error
		first, claimErr = store.Claim(ctx, tx, time.Minute)
		return claimErr
	}); err != nil {
		t.Fatalf("first Claim() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE outbox_events SET lease_until = clock_timestamp() - interval '1 second' WHERE id = $1`, first.ID); err != nil {
		t.Fatalf("expire first report lease: %v", err)
	}
	var replay outbox.Claim
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		var claimErr error
		replay, claimErr = store.Claim(ctx, tx, time.Minute)
		return claimErr
	}); err != nil {
		t.Fatalf("replay Claim() error = %v", err)
	}
	if replay.ID != first.ID || replay.Generation != first.Generation+1 || replay.Topic != string(outbox.TopicReportDigestReady) || !bytes.Equal(replay.Payload, first.Payload) {
		t.Fatalf("replayed claim = %#v, want stable report delivery after %#v", replay, first)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.MarkDelivered(ctx, tx, first.ID, first.Generation)
	}); !errors.Is(err, outbox.ErrLeaseLost) {
		t.Fatalf("stale report completion error = %v, want lease-lost", err)
	}
	if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
		return store.MarkDelivered(ctx, tx, replay.ID, replay.Generation)
	}); err != nil {
		t.Fatalf("winning report completion error = %v", err)
	}
}

func TestDrainerDispatchesClosedEventAndMarksItDelivered(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	dispatcher := &recordingDispatcher{}
	telemetry := &recordingTelemetry{}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease:        time.Minute,
		PollInterval: time.Second,
	}, dispatcher, telemetry)
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}

	processed, err := drainer.ProcessOne(ctx)
	if err != nil {
		t.Fatalf("ProcessOne() error = %v", err)
	}
	if !processed {
		t.Fatal("ProcessOne() = false, want one delivery")
	}
	if len(dispatcher.deliveries) != 1 {
		t.Fatalf("dispatcher deliveries = %d, want one", len(dispatcher.deliveries))
	}
	delivery := dispatcher.deliveries[0]
	if delivery.ID == "" || delivery.Topic != outbox.TopicAuditEventRecorded || delivery.AuditEventID != "123e4567-e89b-42d3-a456-426614174000" {
		t.Fatalf("delivery = %#v, want closed audit event", delivery)
	}
	var delivered bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM outbox_events WHERE id = $1`, delivery.ID).Scan(&delivered); err != nil {
		t.Fatalf("read delivered event: %v", err)
	}
	if !delivered {
		t.Fatal("successful dispatch was not marked delivered")
	}
	if got, want := telemetry.outcomes, []outbox.DeliveryOutcome{outbox.DeliveryClaimed, outbox.DeliveryDelivered}; !slices.Equal(got, want) {
		t.Fatalf("telemetry outcomes = %v, want %v", got, want)
	}
}

func TestDrainerDispatchesReportDigestThroughExistingDispatcher(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueReportDigest(ctx, t, harness.ApplicationPool())

	dispatcher := &recordingDispatcher{}
	telemetry := &recordingTelemetry{}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, dispatcher, telemetry)
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	processed, err := drainer.ProcessOne(ctx)
	if err != nil || !processed {
		t.Fatalf("ProcessOne() processed=%t error=%v", processed, err)
	}
	if len(dispatcher.deliveries) != 1 {
		t.Fatalf("dispatcher deliveries = %d, want one", len(dispatcher.deliveries))
	}
	delivery := dispatcher.deliveries[0]
	if delivery.ID == "" || delivery.Topic != outbox.TopicReportDigestReady || delivery.ReportDigestID != "76ed11f7-dd90-45a7-86e8-3c60a226ba0f" || delivery.AuditEventID != "" {
		t.Fatalf("delivery = %#v, want closed report digest", delivery)
	}
	var delivered bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM outbox_events WHERE id = $1`, delivery.ID).Scan(&delivered); err != nil {
		t.Fatalf("read delivered event: %v", err)
	}
	if !delivered {
		t.Fatal("successful report dispatch was not marked delivered")
	}
	if got, want := telemetry.outcomes, []outbox.DeliveryOutcome{outbox.DeliveryClaimed, outbox.DeliveryDelivered}; !slices.Equal(got, want) {
		t.Fatalf("telemetry outcomes = %v, want %v", got, want)
	}
}

func TestOutboxSchemaRejectsUnknownAndMixedTopicPayloads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)

	tests := map[string]struct {
		topic   string
		payload string
	}{
		"unknown topic":            {topic: "unknown", payload: `{"auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`},
		"audit with report member": {topic: "audit.event-recorded", payload: `{"auditEventId":"123e4567-e89b-42d3-a456-426614174000","reportDigestId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f"}`},
		"report with audit member": {topic: "report.digest-ready", payload: `{"reportDigestId":"76ed11f7-dd90-45a7-86e8-3c60a226ba0f","auditEventId":"123e4567-e89b-42d3-a456-426614174000"}`},
		"report with nil identity": {topic: "report.digest-ready", payload: `{"reportDigestId":"00000000-0000-0000-0000-000000000000"}`},
	}
	for name, test := range tests {
		test := test
		t.Run(name, func(t *testing.T) {
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO outbox_events (topic, payload, created_at, available_at) VALUES ($1, $2::jsonb, clock_timestamp(), clock_timestamp())`, test.topic, test.payload); err == nil {
				t.Fatal("invalid topic/payload persisted")
			}
		})
	}
}

func TestDrainerRunStopsCleanlyWhenCanceled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)

	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease:        time.Minute,
		PollInterval: 10 * time.Millisecond,
	}, &recordingDispatcher{}, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	result := drainer.Start(runCtx)
	cancel()

	select {
	case err, open := <-result:
		if !open {
			t.Fatal("Start() closed without one terminal result")
		}
		if err != nil {
			t.Fatalf("Start() terminal error = %v", err)
		}
		if _, open := <-result; open {
			t.Fatal("Start() result channel remained open")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("drainer did not stop after cancellation")
	}
}

func TestDrainerBoundsDispatchByItsLease(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	// This is a normal successful-delivery probe, so it must leave enough
	// scheduling headroom for the full gate to run the claim, authoritative
	// lease read and dispatcher together. The separate expiry witness below
	// proves the short persisted-lease boundary.
	lease := 24 * time.Hour
	dispatcher := &deadlineDispatcher{maximum: lease, pool: harness.ApplicationPool()}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease:        lease,
		PollInterval: time.Second,
	}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	processed, err := drainer.ProcessOne(ctx)
	if err != nil {
		t.Fatalf("ProcessOne() error = %v", err)
	}
	if !processed || !dispatcher.sawDeadline {
		t.Fatalf("ProcessOne() processed=%t sawDeadline=%t", processed, dispatcher.sawDeadline)
	}
	var delivered bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM outbox_events`).Scan(&delivered); err != nil {
		t.Fatalf("read delivered event: %v", err)
	}
	if !delivered {
		t.Fatal("bounded dispatch did not complete")
	}
}

func TestDrainerUsesPersistedPostgreSQLLeaseForDispatchDeadline(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())
	if _, err := harness.MigrationPool().Exec(ctx, `
CREATE FUNCTION clamp_outbox_test_lease() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	    IF NEW.lease_until IS NOT NULL THEN
	        NEW.lease_until := clock_timestamp() + interval '30 seconds';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER clamp_outbox_test_lease
BEFORE UPDATE OF lease_until ON outbox_events
FOR EACH ROW EXECUTE FUNCTION clamp_outbox_test_lease()`); err != nil {
		t.Fatalf("install lease clamp: %v", err)
	}

	dispatcher := &deadlineDispatcher{maximum: time.Minute, pool: harness.ApplicationPool()}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	processed, err := drainer.ProcessOne(ctx)
	if err != nil {
		t.Fatalf("ProcessOne() error = %v", err)
	}
	if !processed || !dispatcher.sawDeadline {
		t.Fatalf("ProcessOne() processed=%t saw authoritative deadline=%t", processed, dispatcher.sawDeadline)
	}
}

func TestDrainerRunReturnsHardFaults(t *testing.T) {
	t.Parallel()
	for _, phase := range []string{"claim", "decode", "completion"} {
		t.Run(phase, func(t *testing.T) {
			harness := startOutboxSchema(t)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			enqueueAuditEvent(context.Background(), t, harness.ApplicationPool())
			var fault string
			switch phase {
			case "claim":
				fault = `CREATE FUNCTION fail_outbox_test() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'claim fault'; END $$; CREATE TRIGGER fail_outbox_test BEFORE UPDATE OF lease_generation ON outbox_events FOR EACH ROW EXECUTE FUNCTION fail_outbox_test()`
			case "decode":
				fault = `DO $$ DECLARE c record; BEGIN FOR c IN SELECT conname FROM pg_constraint WHERE conrelid='outbox_events'::regclass AND contype='c' AND pg_get_constraintdef(oid) LIKE '%payload%' LOOP EXECUTE format('ALTER TABLE outbox_events DROP CONSTRAINT %I', c.conname); END LOOP; END $$; UPDATE outbox_events SET payload='{}'::jsonb`
			case "completion":
				fault = `CREATE FUNCTION fail_outbox_test() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'completion fault'; END $$; CREATE TRIGGER fail_outbox_test BEFORE UPDATE OF delivered_at ON outbox_events FOR EACH ROW EXECUTE FUNCTION fail_outbox_test()`
			}
			if _, err := harness.MigrationPool().Exec(context.Background(), fault); err != nil {
				t.Fatal(err)
			}
			drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{Lease: time.Minute, PollInterval: 10 * time.Millisecond}, &recordingDispatcher{}, &recordingTelemetry{})
			if err != nil {
				t.Fatal(err)
			}
			if err := drainer.Run(ctx); err == nil {
				t.Fatal("Run swallowed hard fault")
			}
		})
	}
}

func TestDrainerRunSurvivesDispatchThatOutlivesItsLease(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())
	if _, err := harness.MigrationPool().Exec(ctx, `
CREATE FUNCTION clamp_outbox_test_lease() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.lease_until IS NOT NULL THEN
        NEW.lease_until := clock_timestamp() + interval '1 second';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER clamp_outbox_test_lease BEFORE UPDATE OF lease_until ON outbox_events
FOR EACH ROW EXECUTE FUNCTION clamp_outbox_test_lease()`); err != nil {
		t.Fatal(err)
	}
	dispatcher := newIgnoringCancellationDispatcher()
	released := false
	defer func() {
		if !released {
			close(dispatcher.release)
		}
	}()
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{Lease: time.Minute, PollInterval: 50 * time.Millisecond}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	result := drainer.Start(ctx)
	first := waitForDelivery(t, dispatcher.started)
	select {
	case err := <-result:
		t.Fatalf("drainer stopped while dispatch busy: %v", err)
	case delivery := <-dispatcher.started:
		t.Fatalf("overlapping dispatch: %v", delivery)
	case <-time.After(3 * time.Second):
	}
	close(dispatcher.release)
	released = true
	select {
	case next := <-dispatcher.started:
		if next.ID != first.ID {
			t.Fatalf("reclaimed ID = %s, want %s", next.ID, first.ID)
		}
	case err := <-result:
		t.Fatalf("drainer stopped before retry: %v", err)
	case <-ctx.Done():
		t.Fatal("no dispatch after release")
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatalf("Run() = %v", err)
	}
}

func TestDrainerStopsDispatchAtPersistedLeaseDeadline(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())
	if _, err := harness.MigrationPool().Exec(ctx, `
CREATE FUNCTION clamp_outbox_test_lease() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.lease_until IS NOT NULL THEN
        NEW.lease_until := clock_timestamp() + interval '10 seconds';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER clamp_outbox_test_lease
BEFORE UPDATE OF lease_until ON outbox_events
FOR EACH ROW EXECUTE FUNCTION clamp_outbox_test_lease()`); err != nil {
		t.Fatalf("install lease clamp: %v", err)
	}

	dispatcher := newLeaseDeadlineDispatcher(harness.ApplicationPool())
	telemetry := &recordingTelemetry{}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, dispatcher, telemetry)
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	processed, err := drainer.ProcessOne(ctx)
	if err != nil {
		t.Fatalf("ProcessOne() error = %v", err)
	}
	<-dispatcher.finished
	errorClass := "other"
	switch {
	case dispatcher.dispatchErr == nil:
		errorClass = "none"
	case errors.Is(dispatcher.dispatchErr, context.DeadlineExceeded):
		errorClass = "deadline-exceeded"
	case errors.Is(dispatcher.dispatchErr, context.Canceled):
		errorClass = "canceled"
	case errors.Is(dispatcher.dispatchErr, pgx.ErrNoRows):
		errorClass = "no-rows"
	case dispatcher.witness.failure != "":
		errorClass = dispatcher.witness.failure
	}
	t.Logf("persisted lease witness: errorClass=%s contextDeadlineUTC=%s leaseUntilUTC=%s databaseClockUTC=%s localBeforeQueryUTC=%s localAfterQueryUTC=%s clockSamples=%d localLeaseEarliestUTC=%s localLeaseLatestUTC=%s", errorClass,
		dispatcher.witness.contextDeadline.UTC().Format(time.RFC3339Nano),
		dispatcher.witness.leaseUntil.UTC().Format(time.RFC3339Nano),
		dispatcher.witness.databaseClock.UTC().Format(time.RFC3339Nano),
		dispatcher.witness.localBeforeQuery.UTC().Format(time.RFC3339Nano),
		dispatcher.witness.localAfterQuery.UTC().Format(time.RFC3339Nano),
		dispatcher.witness.clockSamples,
		dispatcher.witness.localLeaseEarliest.UTC().Format(time.RFC3339Nano),
		dispatcher.witness.localLeaseLatest.UTC().Format(time.RFC3339Nano))
	if !processed || !dispatcher.sawDeadline {
		t.Fatalf("ProcessOne() processed=%t saw authoritative deadline=%t; dispatcherErrorType=%T deadlineExceeded=%t canceled=%t noRows=%t witness=%+v", processed, dispatcher.sawDeadline, dispatcher.dispatchErr, errors.Is(dispatcher.dispatchErr, context.DeadlineExceeded), errors.Is(dispatcher.dispatchErr, context.Canceled), errors.Is(dispatcher.dispatchErr, pgx.ErrNoRows), *dispatcher.witness)
	}
	if !errors.Is(dispatcher.dispatchErr, context.DeadlineExceeded) {
		t.Fatalf("dispatch was not canceled at its lease deadline: %v", dispatcher.dispatchErr)
	}
	if got, want := telemetry.outcomes, []outbox.DeliveryOutcome{outbox.DeliveryClaimed, outbox.DeliveryLeaseLost}; !slices.Equal(got, want) {
		t.Fatalf("delivery outcomes = %v, want %v", got, want)
	}
	var delivered bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM outbox_events`).Scan(&delivered); err != nil {
		t.Fatalf("read delivered event: %v", err)
	}
	if delivered {
		t.Fatal("dispatch that outlived its persisted lease was marked delivered")
	}
}

func TestDrainerLeaseExpiryReusesIdempotencyKeyAndFencesStaleCompletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	firstDispatcher := newBlockingDispatcher()
	firstTelemetry := &recordingTelemetry{}
	first, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, firstDispatcher, firstTelemetry)
	if err != nil {
		t.Fatalf("NewDrainer(first) error = %v", err)
	}
	firstResult := make(chan processOutcome, 1)
	go func() {
		processed, processErr := first.ProcessOne(ctx)
		firstResult <- processOutcome{processed: processed, err: processErr}
	}()
	firstDelivery := waitForDelivery(t, firstDispatcher.started)

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE outbox_events SET lease_until = clock_timestamp() - interval '1 second' WHERE id = $1`, firstDelivery.ID); err != nil {
		t.Fatalf("expire first lease: %v", err)
	}
	secondDispatcher := &recordingDispatcher{}
	second, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, secondDispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer(second) error = %v", err)
	}
	processed, err := second.ProcessOne(ctx)
	if err != nil || !processed {
		t.Fatalf("second ProcessOne() processed=%t error=%v", processed, err)
	}
	if len(secondDispatcher.deliveries) != 1 || secondDispatcher.deliveries[0].ID != firstDelivery.ID {
		t.Fatalf("reclaimed delivery = %#v, want stable ID %q", secondDispatcher.deliveries, firstDelivery.ID)
	}

	var deliveredBefore time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at FROM outbox_events WHERE id = $1`, firstDelivery.ID).Scan(&deliveredBefore); err != nil {
		t.Fatalf("read winning completion: %v", err)
	}
	close(firstDispatcher.release)
	if result := <-firstResult; result.err != nil || !result.processed {
		t.Fatalf("stale ProcessOne() processed=%t error=%v", result.processed, result.err)
	}

	var deliveredAfter time.Time
	var generation int64
	var attempts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at, lease_generation, attempts FROM outbox_events WHERE id = $1`, firstDelivery.ID).Scan(&deliveredAfter, &generation, &attempts); err != nil {
		t.Fatalf("read fenced completion: %v", err)
	}
	if !deliveredAfter.Equal(deliveredBefore) || generation != 2 || attempts != 2 {
		t.Fatalf("fenced row delivered=%s/%s generation=%d attempts=%d", deliveredBefore, deliveredAfter, generation, attempts)
	}
	if got, want := firstTelemetry.outcomes, []outbox.DeliveryOutcome{outbox.DeliveryClaimed, outbox.DeliveryLeaseLost}; !slices.Equal(got, want) {
		t.Fatalf("stale telemetry outcomes = %v, want %v", got, want)
	}
}

func TestConcurrentDrainersHaveOneClaimant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	dispatcher := newBlockingDispatcher()
	drainers := make([]*outbox.Drainer, 2)
	for index := range drainers {
		var err error
		drainers[index], err = outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
			Lease: time.Minute, PollInterval: time.Second,
		}, dispatcher, &recordingTelemetry{})
		if err != nil {
			t.Fatalf("NewDrainer(%d) error = %v", index, err)
		}
	}

	start := make(chan struct{})
	results := make(chan processOutcome, 2)
	for _, drainer := range drainers {
		go func() {
			<-start
			processed, err := drainer.ProcessOne(ctx)
			results <- processOutcome{processed: processed, err: err}
		}()
	}
	close(start)
	waitForDelivery(t, dispatcher.started)

	var firstResult processOutcome
	select {
	case firstResult = <-results:
	case <-time.After(5 * time.Second):
		t.Fatal("non-claiming drainer remained blocked")
	}
	if firstResult.err != nil || firstResult.processed {
		t.Fatalf("non-claimant ProcessOne() processed=%t error=%v", firstResult.processed, firstResult.err)
	}
	close(dispatcher.release)
	secondResult := <-results
	if secondResult.err != nil || !secondResult.processed {
		t.Fatalf("claimant ProcessOne() processed=%t error=%v", secondResult.processed, secondResult.err)
	}
	if dispatcher.callCount() != 1 {
		t.Fatalf("dispatcher calls = %d, want one", dispatcher.callCount())
	}
}

func TestDrainerCancelsInFlightDispatchWithoutCompletingIt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	dispatcher := newCancelSuccessDispatcher()
	telemetry := &recordingTelemetry{}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, dispatcher, telemetry)
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	result := drainer.Start(runCtx)
	delivery := waitForDelivery(t, dispatcher.started)
	cancel()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Start() terminal error = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("in-flight dispatch ignored shutdown cancellation")
	}
	var delivered bool
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM outbox_events WHERE id = $1`, delivery.ID).Scan(&delivered); err != nil {
		t.Fatalf("read canceled delivery: %v", err)
	}
	if delivered {
		t.Fatal("canceled dispatch was marked delivered")
	}
	if got, want := telemetry.outcomes, []outbox.DeliveryOutcome{outbox.DeliveryClaimed, outbox.DeliveryCanceled}; !slices.Equal(got, want) {
		t.Fatalf("shutdown telemetry outcomes = %v, want %v", got, want)
	}
}

// A dispatch that outlives its lease keeps the drainer busy. Run polls past
// that wait, and a healthy drainer waiting on an in-flight send must not
// record each poll as a failed worker tick.
func TestDrainerBusyWaitIsNotAFailedWorkerTick(t *testing.T) {
	ctx := context.Background()
	capture := obstest.NewCapture(t)
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	dispatcher := newIgnoringCancellationDispatcher()
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: 150 * time.Millisecond, PollInterval: 10 * time.Millisecond,
	}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	result := drainer.Start(runCtx)
	waitForDelivery(t, dispatcher.started)

	ticks := func(outcome string) int64 {
		var total int64
		for _, scope := range capture.Metrics(t).ScopeMetrics {
			for _, m := range scope.Metrics {
				sum, ok := m.Data.(metricdata.Sum[int64])
				if m.Name != "brewmdm.worker.ticks" || !ok {
					continue
				}
				for _, point := range sum.DataPoints {
					if domain, _ := point.Attributes.Value("domain"); domain.AsString() != "outbox" {
						continue
					}
					if got, _ := point.Attributes.Value("outcome"); got.AsString() == outcome {
						total += point.Value
					}
				}
			}
		}
		return total
	}
	deadline := time.Now().Add(5 * time.Second)
	for ticks("failed")+ticks("idle") < 5 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatalf("Start() terminal error = %v", err)
	}
	close(dispatcher.release)
	if failed := ticks("failed"); failed != 0 {
		t.Fatalf("busy drainer recorded %d failed worker ticks, want none", failed)
	}
	if idle := ticks("idle"); idle < 5 {
		t.Fatalf("busy drainer recorded %d idle ticks, want at least 5", idle)
	}
}

func TestDrainerCancellationDoesNotWaitForDispatcherThatIgnoresContext(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	dispatcher := newIgnoringCancellationDispatcher()
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	result := drainer.Start(runCtx)
	waitForDelivery(t, dispatcher.started)
	cancel()

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("Start() terminal error = %v", err)
		}
		close(dispatcher.release)
	case <-time.After(500 * time.Millisecond):
		close(dispatcher.release)
		terminalErr := <-result
		t.Fatalf("drainer shutdown waited for a dispatcher that ignored cancellation (terminal error: %v)", terminalErr)
	}
}

func TestDrainerDoesNotStartAnotherDispatchAfterUncooperativeCancellation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())

	dispatcher := newIgnoringCancellationDispatcher()
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}
	runCtx, cancel := context.WithCancel(ctx)
	result := drainer.Start(runCtx)
	first := waitForDelivery(t, dispatcher.started)
	cancel()
	if err := <-result; err != nil {
		t.Fatalf("Start() terminal error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE outbox_events SET lease_until = clock_timestamp() - interval '1 second' WHERE id = $1`, first.ID); err != nil {
		t.Fatalf("expire abandoned lease: %v", err)
	}

	secondCtx, cancelSecond := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancelSecond()
	_, secondErr := drainer.ProcessOne(secondCtx)
	close(dispatcher.release)
	if secondErr == nil {
		t.Fatal("ProcessOne() started another dispatch while the canceled dispatcher was still running")
	}
	select {
	case delivery := <-dispatcher.started:
		t.Fatalf("unexpected second dispatch = %#v", delivery)
	default:
	}
}

func storepkgWithTx(ctx context.Context, pool interface {
	Acquire(context.Context) (*pgxpool.Conn, error)
}, operation func(pgx.Tx) error) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, operation)
}

func startOutboxSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{
		"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql",
		"000000000111_notification_catalogue.sql", "000000000112_notification_sinks.sql", "000000000119_notification_delivery_producers.sql",
		"000000000120_notification_rate_limits.sql", "000000000126_notification_configuration.sql", "000000000152_notification_management.sql",
		"000000001170_notification_teams_automation.sql", "000000001620_notification_outbox.sql",
	} {
		// #nosec G304 -- name is selected only from the static test-owned list above.
		content, err := os.ReadFile("../../db/schema/" + name)
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func enqueueAuditEvent(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	entry, err := outbox.AuditEventRecorded("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatalf("AuditEventRecorded() error = %v", err)
	}
	if err := storepkgWithTx(ctx, pool, func(tx pgx.Tx) error {
		return outbox.NewPostgresStore().Enqueue(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("enqueue event: %v", err)
	}
}

func enqueueReportDigest(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	entry, err := outbox.ReportDigestReady("76ed11f7-dd90-45a7-86e8-3c60a226ba0f")
	if err != nil {
		t.Fatalf("ReportDigestReady() error = %v", err)
	}
	if err := storepkgWithTx(ctx, pool, func(tx pgx.Tx) error {
		return outbox.NewPostgresStore().Enqueue(ctx, tx, entry)
	}); err != nil {
		t.Fatalf("enqueue report digest: %v", err)
	}
}

func waitForDelivery(t *testing.T, deliveries <-chan outbox.Delivery) outbox.Delivery {
	t.Helper()
	select {
	case delivery := <-deliveries:
		return delivery
	case <-time.After(5 * time.Second):
		t.Fatal("dispatcher was not called")
		return outbox.Delivery{}
	}
}

type recordingDispatcher struct {
	deliveries []outbox.Delivery
}

func (dispatcher *recordingDispatcher) Dispatch(_ context.Context, delivery outbox.Delivery) error {
	dispatcher.deliveries = append(dispatcher.deliveries, delivery)
	return nil
}

type recordingTelemetry struct {
	outcomes []outbox.DeliveryOutcome
}

func (telemetry *recordingTelemetry) RecordOutboxDelivery(_ context.Context, event outbox.DeliveryTelemetry) {
	telemetry.outcomes = append(telemetry.outcomes, event.Outcome())
}

type deadlineDispatcher struct {
	maximum time.Duration
	pool    interface {
		QueryRow(context.Context, string, ...any) pgx.Row
	}
	now         func() time.Time
	sawDeadline bool
	witness     *leaseDeadlineWitness
}

// Only the persisted-expiry probe records this sanitized failure witness. Its
// reader waits for finished to close, after all dispatcher writes have completed.
// No delivery identity, payload or raw database error is retained in the witness.
type leaseDeadlineWitness struct {
	failure            string
	contextDeadline    time.Time
	hasContextDeadline bool
	remainingAtEntry   time.Duration
	leaseUntil         time.Time
	localBeforeQuery   time.Time
	localAfterQuery    time.Time
	databaseClock      time.Time
	clockSamples       int
	localLeaseEarliest time.Time
	localLeaseLatest   time.Time
}

// Fixed work, not an until-green retry: every sample participates in consistency
// validation, even if an earlier bracket alone appears to prove the deadline.
const leaseClockSampleCount = 8

type leaseClockSample struct {
	leaseUntil    time.Time
	databaseClock time.Time
	before        time.Time
	after         time.Time
}

func intersectLeaseClockBounds(samples []leaseClockSample) (earliest, latest time.Time, err error) {
	if len(samples) == 0 {
		return time.Time{}, time.Time{}, errors.New("lease clock bounds are empty")
	}
	for index, sample := range samples {
		if sample.leaseUntil.IsZero() || sample.databaseClock.IsZero() || sample.before.IsZero() || sample.after.IsZero() || sample.after.Before(sample.before) {
			return time.Time{}, time.Time{}, errors.New("lease clock sample is invalid")
		}
		if !sample.leaseUntil.Equal(samples[0].leaseUntil) {
			return time.Time{}, time.Time{}, errors.New("persisted lease changed while sampling")
		}
		// Database time was sampled inside [before, after]. Translate the
		// database-only remaining duration into that local (monotonic) bracket.
		// The intersection retains the strongest conservative lower bound, not
		// the permissive upper endpoint or an arbitrary clock-skew tolerance.
		remaining := sample.leaseUntil.Sub(sample.databaseClock)
		lower, upper := sample.before.Add(remaining), sample.after.Add(remaining)
		if index == 0 || lower.After(earliest) {
			earliest = lower
		}
		if index == 0 || upper.Before(latest) {
			latest = upper
		}
	}
	if earliest.After(latest) {
		return earliest, latest, errors.New("lease clock bounds are inconsistent")
	}
	return earliest, latest, nil
}

type leaseDeadlineDispatcher struct {
	*deadlineDispatcher
	finished    chan struct{}
	dispatchErr error
}

func newLeaseDeadlineDispatcher(pool *pgxpool.Pool) *leaseDeadlineDispatcher {
	return &leaseDeadlineDispatcher{
		deadlineDispatcher: &deadlineDispatcher{maximum: time.Minute, pool: pool, witness: &leaseDeadlineWitness{}},
		finished:           make(chan struct{}),
	}
}

func (dispatcher *leaseDeadlineDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	defer close(dispatcher.finished)
	if err := dispatcher.deadlineDispatcher.Dispatch(ctx, delivery); err != nil {
		dispatcher.dispatchErr = err
		return err
	}
	<-ctx.Done()
	dispatcher.dispatchErr = ctx.Err()
	return ctx.Err()
}

func (dispatcher *deadlineDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	deadline, ok := ctx.Deadline()
	if dispatcher.witness != nil {
		dispatcher.witness.contextDeadline = deadline
		dispatcher.witness.hasContextDeadline = ok
	}
	if !ok {
		if dispatcher.witness != nil {
			dispatcher.witness.failure = "dispatch context has no deadline"
		}
		return errors.New("dispatch context has no deadline")
	}
	now := dispatcher.now
	if now == nil {
		now = time.Now
	}
	remaining := deadline.Sub(now())
	if dispatcher.witness != nil {
		dispatcher.witness.remainingAtEntry = remaining
	}
	if remaining <= 0 || remaining > dispatcher.maximum {
		if dispatcher.witness != nil {
			dispatcher.witness.failure = "dispatch deadline is outside lease"
		}
		return errors.New("dispatch deadline is outside lease")
	}
	samples := make([]leaseClockSample, leaseClockSampleCount)
	for index := range samples {
		sample := &samples[index]
		sample.before = now()
		err := dispatcher.pool.QueryRow(ctx, `SELECT lease_until, clock_timestamp() FROM outbox_events WHERE id = $1`, delivery.ID).Scan(&sample.leaseUntil, &sample.databaseClock)
		sample.after = now()
		if dispatcher.witness != nil {
			dispatcher.witness.localBeforeQuery = sample.before
			dispatcher.witness.localAfterQuery = sample.after
			dispatcher.witness.databaseClock = sample.databaseClock
			dispatcher.witness.leaseUntil = sample.leaseUntil
			dispatcher.witness.clockSamples = index + 1
		}
		if err != nil {
			if dispatcher.witness != nil {
				dispatcher.witness.failure = "lease query failed"
			}
			return err
		}
	}
	earliest, latest, err := intersectLeaseClockBounds(samples)
	if dispatcher.witness != nil {
		dispatcher.witness.localLeaseEarliest = earliest
		dispatcher.witness.localLeaseLatest = latest
	}
	if err == nil {
		switch {
		case deadline.After(latest):
			err = errors.New("dispatch deadline exceeds database lease")
		case deadline.After(earliest):
			err = errors.New("dispatch deadline clock bound is ambiguous")
		}
	}
	if err != nil {
		if dispatcher.witness != nil {
			dispatcher.witness.failure = err.Error()
		}
		return err
	}
	dispatcher.sawDeadline = true
	return nil
}

type processOutcome struct {
	processed bool
	err       error
}

type blockingDispatcher struct {
	started chan outbox.Delivery
	release chan struct{}
	mu      sync.Mutex
	calls   int
}

type cancelSuccessDispatcher struct {
	started chan outbox.Delivery
}

type ignoringCancellationDispatcher struct {
	started chan outbox.Delivery
	release chan struct{}
}

func newCancelSuccessDispatcher() *cancelSuccessDispatcher {
	return &cancelSuccessDispatcher{started: make(chan outbox.Delivery, 1)}
}

func newIgnoringCancellationDispatcher() *ignoringCancellationDispatcher {
	return &ignoringCancellationDispatcher{started: make(chan outbox.Delivery, 1), release: make(chan struct{})}
}

func (dispatcher *ignoringCancellationDispatcher) Dispatch(_ context.Context, delivery outbox.Delivery) error {
	dispatcher.started <- delivery
	<-dispatcher.release
	return nil
}

func (dispatcher *cancelSuccessDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	dispatcher.started <- delivery
	<-ctx.Done()
	return nil
}

func newBlockingDispatcher() *blockingDispatcher {
	return &blockingDispatcher{started: make(chan outbox.Delivery, 1), release: make(chan struct{})}
}

func (dispatcher *blockingDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	dispatcher.mu.Lock()
	dispatcher.calls++
	dispatcher.mu.Unlock()
	dispatcher.started <- delivery
	select {
	case <-dispatcher.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (dispatcher *blockingDispatcher) callCount() int {
	dispatcher.mu.Lock()
	defer dispatcher.mu.Unlock()
	return dispatcher.calls
}
