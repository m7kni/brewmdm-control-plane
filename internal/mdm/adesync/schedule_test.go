package adesync

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

func TestADEScheduleTwoReplicasClockAndFailureAlarm(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, sink, subscription := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, []any{sink, owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'mdm.ade.sync-failed',$3,clock_timestamp())`, []any{subscription, sink, owner}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	publisher, err := notification.NewPublisher(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	one, err := NewScheduleRunner(h.ApplicationPool(), publisher)
	if err != nil {
		t.Fatal(err)
	}
	two, err := NewScheduleRunner(h.ApplicationPool(), publisher)
	if err != nil {
		t.Fatal(err)
	}
	var clock time.Time
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&clock); err != nil {
		t.Fatal(err)
	}
	now := func(context.Context, pgx.Tx) (time.Time, error) { return clock, nil }
	one.now = now
	two.now = now
	var calls atomic.Int32
	entered, release := make(chan struct{}), make(chan struct{})
	deny := false
	client := wireClient(t, func(r *http.Request) (*http.Response, error) {
		n := calls.Add(1)
		if n == 1 {
			close(entered)
			select {
			case <-release:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
		}
		if deny {
			return reply(403, `{"error":"ACCESS_DENIED","private":"constructed-private-token-value"}`), nil
		}
		return reply(200, page("cursor", false, `{"serial_number":"A","op_type":"modified","op_date":"2030-01-01T00:00:00Z"}`)), nil
	})
	b := Binding{"server", "v1"}
	service, err := New(client, store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return fixtureNow }
	done := make(chan error, 1)
	go func() {
		ran, err := one.RunDue(ctx, b, service.SyncWithSummary)
		if err == nil && !ran {
			err = ErrUnavailable
		}
		done <- err
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("admitted run failed before provider: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if ran, err := two.RunDue(ctx, b, service.SyncWithSummary); err != nil || ran {
		t.Fatalf("second replica admitted while first in provider: %t %v", ran, err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("single-flight calls=%d", calls.Load())
	}
	cadence, err := adminapi.ADESyncCadenceV1()
	if err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(cadence - time.Nanosecond)
	if ran, err := two.RunDue(ctx, b, service.SyncWithSummary); err != nil || ran {
		t.Fatalf("admitted before daily due: %t %v", ran, err)
	}
	clock = clock.Add(time.Nanosecond)
	deny = true
	if ran, err := two.RunDue(ctx, b, service.SyncWithSummary); !ran || err == nil {
		t.Fatalf("daily failed run: %t %v", ran, err)
	}
	if ran, err := one.RunDue(ctx, b, service.SyncWithSummary); ran || err != nil {
		t.Fatalf("failed admission was replayed: %t %v", ran, err)
	}
	var deliveries, outbox int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1`, subscription).Scan(&deliveries); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested' AND payload->>'subscriptionId'=$1`, subscription.String()).Scan(&outbox); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 || outbox != 1 {
		t.Fatalf("alarm did not reach existing notification/outbox path: deliveries=%d outbox=%d", deliveries, outbox)
	}
	var raw string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(r))::text FROM mdm_ade_scheduled_syncs r`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 || strings.Contains(raw, "constructed-private-token-value") {
		t.Fatal("missing durable outcome or private provider text persisted")
	}
	// A different authenticated configured server gets its own due admission;
	// historical server rows neither enable it nor share its cadence.
	deny = false
	otherClient := wireClient(t, func(*http.Request) (*http.Response, error) {
		return reply(200, page("other-cursor", false, `{"serial_number":"B"}`)), nil
	})
	other, err := New(otherClient, store, Binding{"other-server", "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	other.now = func() time.Time { return fixtureNow }
	if ran, err := one.RunDue(ctx, Binding{"other-server", "v1"}, other.SyncWithSummary); !ran || err != nil {
		t.Fatalf("per-server admission missing: %t %v", ran, err)
	}
}

// Shutdown or an operator interrupt is not a sync failure: no failed outcome,
// no alarm delivery, and a scheduled admission is returned for the next tick.
// The run's own deadline remains a failure (covered above via provider denial).
func TestADEScheduleCancellationRecordsNoFailureAlarm(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, sink, subscription := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, []any{sink, owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'mdm.ade.sync-failed',$3,clock_timestamp())`, []any{subscription, sink, owner}},
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	publisher, err := notification.NewPublisher(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	runner, err := NewScheduleRunner(h.ApplicationPool(), publisher)
	if err != nil {
		t.Fatal(err)
	}
	var interrupt atomic.Pointer[context.CancelFunc]
	client := wireClient(t, func(r *http.Request) (*http.Response, error) {
		if stop := interrupt.Load(); stop != nil {
			(*stop)()
			<-r.Context().Done()
			return nil, r.Context().Err()
		}
		return reply(200, page("cursor", false, `{"serial_number":"A","op_type":"modified","op_date":"2030-01-01T00:00:00Z"}`)), nil
	})
	b := Binding{"server", "v1"}
	service, err := New(client, store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	service.now = func() time.Time { return fixtureNow }
	service.WithFailureReporter(runner)
	cancelled := func(t *testing.T, call func(context.Context) error) {
		t.Helper()
		callCtx, stop := context.WithCancel(ctx)
		defer stop()
		interrupt.Store(&stop)
		defer interrupt.Store(nil)
		if err := call(callCtx); err == nil {
			t.Fatal("cancelled sync reported success")
		}
	}
	failures := func(t *testing.T) (rows, deliveries int) {
		t.Helper()
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_scheduled_syncs WHERE succeeded=false`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1`, subscription).Scan(&deliveries); err != nil {
			t.Fatal(err)
		}
		return rows, deliveries
	}

	t.Run("operator interrupt", func(t *testing.T) {
		cancelled(t, func(ctx context.Context) error { _, err := service.SyncWithSummary(ctx); return err })
		if rows, deliveries := failures(t); rows != 0 || deliveries != 0 {
			t.Fatalf("interrupt recorded failure: rows=%d deliveries=%d", rows, deliveries)
		}
	})
	t.Run("scheduled shutdown", func(t *testing.T) {
		scheduled, err := New(client, store, b, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		scheduled.now = func() time.Time { return fixtureNow }
		cancelled(t, func(ctx context.Context) error {
			ran, err := runner.RunDue(ctx, b, scheduled.SyncWithSummary)
			if !ran {
				t.Fatal("due run not admitted")
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("shutdown error = %v, want context.Canceled", err)
			}
			return err
		})
		if rows, deliveries := failures(t); rows != 0 || deliveries != 0 {
			t.Fatalf("shutdown recorded failure: rows=%d deliveries=%d", rows, deliveries)
		}
		var unfinished int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_scheduled_syncs WHERE completed_at IS NULL`).Scan(&unfinished); err != nil || unfinished != 1 {
			t.Fatalf("interrupted run not retained unfinished: %d %v", unfinished, err)
		}
		// The admission was returned: the next tick after restart runs at once.
		if ran, err := runner.RunDue(ctx, b, scheduled.SyncWithSummary); !ran || err != nil {
			t.Fatalf("returned admission not re-admitted: %t %v", ran, err)
		}
		if ran, err := runner.RunDue(ctx, b, scheduled.SyncWithSummary); ran || err != nil {
			t.Fatalf("completed run re-admitted before cadence: %t %v", ran, err)
		}
	})
	// A restart loop must not turn the daily cadence into one provider call
	// per restart: the slot is handed back at most once in a row.
	t.Run("consecutive shutdowns", func(t *testing.T) {
		loop := Binding{"restart-loop-server", "v1"}
		scheduled, err := New(client, store, loop, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		scheduled.now = func() time.Time { return fixtureNow }
		for attempt := 1; attempt <= 2; attempt++ {
			cancelled(t, func(ctx context.Context) error {
				ran, err := runner.RunDue(ctx, loop, scheduled.SyncWithSummary)
				if !ran {
					t.Fatalf("shutdown %d: due run not admitted", attempt)
				}
				return err
			})
		}
		if ran, err := runner.RunDue(ctx, loop, scheduled.SyncWithSummary); ran || err != nil {
			t.Fatalf("second consecutive shutdown handed the slot back again: %t %v", ran, err)
		}
		if rows, deliveries := failures(t); rows != 0 || deliveries != 0 {
			t.Fatalf("shutdown loop recorded failure: rows=%d deliveries=%d", rows, deliveries)
		}
	})
}
