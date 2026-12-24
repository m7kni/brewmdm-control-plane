package notification

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// recordOutcome records one MDM command outcome the way the command queue does.
func (h *emergencyHarness) recordOutcome(ctx context.Context, t *testing.T, event EventType) (record string, subject, related Ref) {
	t.Helper()
	record = uuid.NewString()
	subject, related = Ref{Kind: SubjectOperation, ID: uuid.NewString()}, Ref{Kind: SubjectEnrolment, ID: uuid.NewString()}
	if err := store.WithTx(ctx, h.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return RecordSubjectInTx(ctx, tx, event, record, &subject, &related)
	}); err != nil {
		t.Fatal(err)
	}
	return record, subject, related
}

// Recording admits nothing. The consumer fans recorded events out in order,
// with the payload the record describes, and a replay adds nothing.
func TestRecordedEventsFanOutInOrderAndOnce(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, MDMCommandCompleted, MDMCommandFailed)
	type want struct {
		event            EventType
		record           string
		subject, related Ref
		occurredAt       time.Time
	}
	var wants []want
	for _, event := range []EventType{MDMCommandCompleted, MDMCommandFailed, MDMCommandCompleted} {
		next := want{event: event}
		next.record, next.subject, next.related = h.recordOutcome(ctx, t, event)
		if err := h.pool.QueryRow(ctx, "SELECT occurred_at FROM notification_event_records WHERE id=$1", next.record).Scan(&next.occurredAt); err != nil {
			t.Fatal(err)
		}
		wants = append(wants, next)
	}
	if got := h.count(ctx, t, "SELECT (SELECT count(*) FROM notification_deliveries)+(SELECT count(*) FROM notification_delivery_rate_windows)"); got != 0 {
		t.Fatalf("recording already admitted or queued a delivery: %d rows", got)
	}
	if got := h.count(ctx, t, "SELECT count(*) FROM outbox_events"); got != len(wants) {
		t.Fatalf("recorded intents = %d, want one for each event", got)
	}
	h.drain(ctx, t)
	for range 2 {
		seen := h.receiver.accepted()
		if len(seen) != len(wants) {
			t.Fatalf("receiver accepted %d deliveries, want %d", len(seen), len(wants))
		}
		for index, want := range wants {
			var payload struct {
				SchemaVersion int       `json:"schemaVersion"`
				EventType     EventType `json:"eventType"`
				EventRecordID string    `json:"eventRecordId"`
				OccurredAt    time.Time `json:"occurredAt"`
				Subject       Ref       `json:"subject"`
				Related       Ref       `json:"related"`
			}
			if err := json.Unmarshal(seen[index].body, &payload); err != nil {
				t.Fatal(err)
			}
			if payload.SchemaVersion != 2 || payload.EventType != want.event || payload.EventRecordID != want.record || !payload.OccurredAt.Equal(want.occurredAt) || payload.Subject != want.subject || payload.Related != want.related {
				t.Fatalf("delivery %d = %s, want %+v", index, seen[index].body, want)
			}
		}
		if got := h.count(ctx, t, "SELECT sum(delivered_count) FROM notification_delivery_rate_windows"); got != len(wants) {
			t.Fatalf("admitted = %d, want %d", got, len(wants))
		}
		// A lost completion marker replays every fan-out.
		if _, err := h.pool.Exec(ctx, "UPDATE outbox_events SET delivered_at=NULL,lease_until=NULL WHERE id NOT IN (SELECT outbox_event_id FROM notification_deliveries)"); err != nil {
			t.Fatal(err)
		}
		h.drain(ctx, t)
	}
}

// Two consumers holding the same fan-out admit and queue it once.
func TestConcurrentFanOutAdmitsOnce(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, MDMCommandCompleted)
	record, _, _ := h.recordOutcome(ctx, t, MDMCommandCompleted)
	start, results := make(chan struct{}), make(chan error, 4)
	for range cap(results) {
		go func() {
			<-start
			results <- h.dispatcher.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicNotificationFanOutRequested, NotificationEventRecordID: record})
		}()
	}
	close(start)
	for range cap(results) {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	if deliveries, admitted := h.count(ctx, t, "SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1", record), h.count(ctx, t, "SELECT sum(delivered_count) FROM notification_delivery_rate_windows"); deliveries != 1 || admitted != 1 {
		t.Fatalf("deliveries=%d admitted=%d, want one of each", deliveries, admitted)
	}
}

// A failed fan-out leaves no partial admission, backs off, is never given up
// and delivers once the fault clears.
func TestFailedFanOutBacksOffAndIsNeverDeadLettered(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, MDMCommandCompleted)
	exec := func(sql string) {
		t.Helper()
		if _, err := h.harness.MigrationPool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE FUNCTION fail_fan_out() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fan-out fault'; END $$`)
	exec(`CREATE TRIGGER fail_fan_out BEFORE INSERT ON notification_deliveries FOR EACH ROW EXECUTE FUNCTION fail_fan_out()`)
	record, _, _ := h.recordOutcome(ctx, t, MDMCommandCompleted)
	// Both sides of the attempt bound that ends an external delivery.
	for _, attempts := range []int{outboxAttemptBound(t) - 1, outboxAttemptBound(t) + 1} {
		if _, err := h.pool.Exec(ctx, "UPDATE outbox_events SET attempts=$1,available_at=clock_timestamp()-interval '1 second',lease_until=NULL", attempts); err != nil {
			t.Fatal(err)
		}
		if processed, err := h.drainer.ProcessOne(ctx); err != nil || !processed {
			t.Fatalf("ProcessOne() = %t, %v", processed, err)
		}
		var waiting, ended bool
		if err := h.pool.QueryRow(ctx, "SELECT available_at>clock_timestamp() AND lease_until IS NULL, delivered_at IS NOT NULL OR dead_lettered_at IS NOT NULL FROM outbox_events").Scan(&waiting, &ended); err != nil || !waiting || ended {
			t.Fatalf("after failed attempt %d: waiting=%t ended=%t err=%v, want a retry", attempts+1, waiting, ended, err)
		}
		if got := h.count(ctx, t, "SELECT COALESCE(sum(delivered_count),0)+(SELECT count(*) FROM notification_delivery_rate_drops) FROM notification_delivery_rate_windows"); got != 0 {
			t.Fatalf("a failed fan-out kept %d admissions or drops", got)
		}
	}
	exec(`DROP TRIGGER fail_fan_out ON notification_deliveries`)
	if _, err := h.pool.Exec(ctx, "UPDATE outbox_events SET available_at=clock_timestamp()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	h.drain(ctx, t)
	if got := h.receiver.accepted(); len(got) != 1 {
		t.Fatalf("receiver accepted %d deliveries of %s after the fault, want 1", len(got), record)
	}
}

// A sink paused when the consumer runs gets a drop receipt and no delivery, and
// an event nobody subscribes to, or whose transaction rolls back, leaves nothing.
func TestRecordedEventHonoursPauseSubscriptionAndRollback(t *testing.T) {
	t.Parallel()
	ctx, h := newEmergencyHarness(t, 0, MDMCommandCompleted)
	empty := func(when string) {
		t.Helper()
		if got := h.count(ctx, t, "SELECT (SELECT count(*) FROM notification_event_records)+(SELECT count(*) FROM outbox_events)"); got != 0 {
			t.Fatalf("%s left %d rows", when, got)
		}
	}
	h.recordOutcome(ctx, t, MDMCommandFailed)
	empty("an event nobody subscribes to")
	rollback := errors.New("synthetic rollback")
	if err := store.WithTx(ctx, h.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := RecordSubjectInTx(ctx, tx, MDMCommandCompleted, uuid.NewString(), nil, nil); err != nil {
			return err
		}
		return rollback
	}); !errors.Is(err, rollback) {
		t.Fatalf("rolled back record = %v", err)
	}
	empty("a rolled back record")
	if err := RecordSubjectInTx(ctx, nil, MDMCommandCompleted, uuid.NewString(), nil, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("record without a transaction = %v", err)
	}
	record, _, _ := h.recordOutcome(ctx, t, MDMCommandCompleted)
	if _, err := h.pool.Exec(ctx, "UPDATE notification_sinks SET paused_at=clock_timestamp(),failure_run_started_at=clock_timestamp()-interval '2 hours',consecutive_failures=10"); err != nil {
		t.Fatal(err)
	}
	h.drain(ctx, t)
	if drops, deliveries := h.count(ctx, t, "SELECT count(*) FROM notification_paused_drops WHERE event_record_id=$1", record), h.count(ctx, t, "SELECT count(*) FROM notification_deliveries"); drops != 1 || deliveries != 0 {
		t.Fatalf("paused sink drops=%d deliveries=%d, want one drop", drops, deliveries)
	}
}
