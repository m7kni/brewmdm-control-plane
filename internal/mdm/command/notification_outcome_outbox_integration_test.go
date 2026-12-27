//go:build !no_testdb

package command

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/delivery"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/micromdm/plist"
)

// outcomeDeviceDeadline is how long one device's result may take while another
// transaction is held open.
const outcomeDeviceDeadline = 3 * time.Second

// subscribeOutcomes adds one email sink subscribed to both MDM command outcome
// events and returns the subscription of each.
func subscribeOutcomes(ctx context.Context, t *testing.T, pool *pgxpool.Pool) (completed, failed uuid.UUID) {
	t.Helper()
	var owner, sink uuid.UUID
	if err := pool.QueryRow(ctx, `WITH person AS (INSERT INTO users(state) VALUES('active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO notification_sinks (id, kind, email_recipient_revision_id, email_recipient_dek_generation, email_recipient_aad_version, email_recipient_nonce, email_recipient_ciphertext, email_recipient_tag, created_by_user_id, created_at) VALUES (gen_random_uuid(), 'email', gen_random_uuid(), 1, 1, decode(repeat('00',12),'hex'), decode('01','hex'), decode(repeat('00',16),'hex'), $1, clock_timestamp()) RETURNING id`, owner).Scan(&sink); err != nil {
		t.Fatal(err)
	}
	for event, target := range map[string]*uuid.UUID{"mdm.command.completed": &completed, "mdm.command.failed": &failed} {
		if err := pool.QueryRow(ctx, `INSERT INTO notification_subscriptions (id, sink_id, event_type, created_by_user_id, created_at) VALUES (gen_random_uuid(), $1, $2, $3, clock_timestamp()) RETURNING id`, sink, event, owner).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	return completed, failed
}

type countingOutcomeEmail struct{ sent atomic.Int64 }

func (sender *countingOutcomeEmail) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	sender.sent.Add(1)
	return email.Receipt{Queued: message.To}, nil
}

type outcomeRecipientCipher struct{}

func (outcomeRecipientCipher) Seal(context.Context, string, []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{}, errors.New("the fixture only opens recipients")
}

func (outcomeRecipientCipher) Open(context.Context, string, endpointsecret.SealedValue) ([]byte, error) {
	return []byte("owner@example.test"), nil
}

type ignoringOutcomeDispatcher struct{}

func (ignoringOutcomeDispatcher) Dispatch(context.Context, outbox.Delivery) error { return nil }

type ignoringOutcomeTelemetry struct{}

func (ignoringOutcomeTelemetry) RecordOutboxDelivery(context.Context, outbox.DeliveryTelemetry) {}

// newOutcomeDrain wires the notification dispatcher and the outbox drainer the
// way the process does and returns a drain that runs until nothing is due.
func newOutcomeDrain(t *testing.T, pool *pgxpool.Pool) (func(context.Context), *countingOutcomeEmail) {
	t.Helper()
	sender := &countingOutcomeEmail{}
	dispatcher, err := notification.NewDispatcher(pool, outcomeRecipientCipher{}, notification.WebhookLimits{MaximumBodyBytes: 64 << 10, Timeout: time.Second}, sender, email.Address{Address: "sender@example.test"}, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	composite, err := delivery.NewCompositeDispatcher(ignoringOutcomeDispatcher{}, ignoringOutcomeDispatcher{}, dispatcher)
	if err != nil {
		t.Fatal(err)
	}
	drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, composite, ignoringOutcomeTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	return func(ctx context.Context) {
		t.Helper()
		for range 100 {
			processed, err := drainer.ProcessOne(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !processed {
				return
			}
		}
		t.Fatal("outbox did not drain")
	}, sender
}

// fetchOutcomeCommand queues one command and has the device fetch it.
func fetchOutcomeCommand(ctx context.Context, t *testing.T, queue *PostgresQueue, enrolment uuid.UUID) (string, uuid.UUID) {
	t.Helper()
	commandUUID := uuid.NewString()
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), QueueCommand{EnrolmentID: enrolment, UUID: commandUUID, RequestType: "Settings", Raw: []byte("settings " + commandUUID), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if reply, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil || reply.Command == nil || reply.Command.UUID != commandUUID {
		t.Fatalf("fetch %s: %+v err=%v", commandUUID, reply.Command, err)
	}
	var queueID uuid.UUID
	if err := queue.Pool().QueryRow(ctx, `SELECT q.id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, commandUUID).Scan(&queueID); err != nil {
		t.Fatal(err)
	}
	return commandUUID, queueID
}

func answerOutcome(ctx context.Context, queue *PostgresQueue, enrolment uuid.UUID, commandUUID, status string) error {
	raw, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Status": status, "UDID": "outcome"})
	if err != nil {
		return err
	}
	_, err = queue.ReportAndNext(ctx, enrolment, Result{CommandUUID: commandUUID, Status: status, Raw: raw})
	return err
}

// outcomeState is everything the notification side holds about one queue entry.
type outcomeState struct {
	Records, Intents, Deliveries int
	Event                        string
}

func readOutcomeState(ctx context.Context, t *testing.T, pool *pgxpool.Pool, queueID uuid.UUID) outcomeState {
	t.Helper()
	var state outcomeState
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM notification_event_records WHERE id=$1),
		(SELECT count(*) FROM outbox_events WHERE topic IN ('notification.delivery-requested','notification.fan-out-requested') AND payload->>'eventRecordId'=$1::text AND delivered_at IS NULL),
		(SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1),
		COALESCE((SELECT event_type FROM notification_event_records WHERE id=$1),'')`, queueID).Scan(&state.Records, &state.Intents, &state.Deliveries, &state.Event); err != nil {
		t.Fatal(err)
	}
	return state
}

// One device's result transaction stays open through its observer. Another
// device's result must not wait for it, and both outcomes are published once.
func TestMDMCommandOutcomeOfASlowDeviceBlocksNoOtherDevice(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	subscribeOutcomes(ctx, t, pool)
	slow := seedQueueEnrolment(ctx, t, h, "outcome-slow")
	other := seedQueueEnrolment(ctx, t, h, "outcome-other")
	inObserver, release := make(chan struct{}), make(chan struct{})
	queue := NewPostgresQueue(pool, func(ctx context.Context, _ pgx.Tx, _ *mdmboundary.TargetMutationScope, enrolmentID uuid.UUID, _ Result) error {
		if enrolmentID != slow {
			return nil
		}
		close(inObserver)
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	slowCommand, slowQueue := fetchOutcomeCommand(ctx, t, queue, slow)
	otherCommand, otherQueue := fetchOutcomeCommand(ctx, t, queue, other)
	slowDone := make(chan error, 1)
	go func() { slowDone <- answerOutcome(ctx, queue, slow, slowCommand, "Acknowledged") }()
	select {
	case <-inObserver:
	case err := <-slowDone:
		t.Fatalf("slow device's result ended before its observer: %v", err)
	}

	otherCtx, otherCancel := context.WithTimeout(ctx, outcomeDeviceDeadline)
	otherErr := answerOutcome(otherCtx, queue, other, otherCommand, "Acknowledged")
	otherCancel()
	close(release)
	if err := <-slowDone; err != nil {
		t.Fatalf("slow device's result = %v", err)
	}
	if otherErr != nil {
		t.Fatalf("another device's result waited for the slow one: %v", otherErr)
	}

	drain, sender := newOutcomeDrain(t, pool)
	drain(ctx)
	want := outcomeState{Records: 1, Deliveries: 1, Event: "mdm.command.completed"}
	for name, queueID := range map[string]uuid.UUID{"slow": slowQueue, "other": otherQueue} {
		if got := readOutcomeState(ctx, t, pool, queueID); got != want {
			t.Fatalf("%s device outcome = %+v, want %+v", name, got, want)
		}
	}
	if sent := sender.sent.Load(); sent != 2 {
		t.Fatalf("sent %d messages for two outcomes", sent)
	}
}

// Another producer, or the outbox consumer itself, may hold a subscription and
// the fleet rate window. A device's result waits for neither.
func TestMDMCommandOutcomeWaitsForNoSubscriptionOrRateLock(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	subscribeOutcomes(ctx, t, pool)
	enrolment := seedQueueEnrolment(ctx, t, h, "outcome-locks")
	queue := NewPostgresQueue(pool)
	commandUUID, queueID := fetchOutcomeCommand(ctx, t, queue, enrolment)
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM notification_subscriptions FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if _, err := holder.Exec(ctx, `INSERT INTO notification_delivery_rate_windows (window_started_at, delivered_count)
		SELECT date_trunc('minute', clock_timestamp()) + step * interval '1 minute', 0 FROM generate_series(0, 1) AS step`); err != nil {
		t.Fatal(err)
	}
	deviceCtx, deviceCancel := context.WithTimeout(ctx, outcomeDeviceDeadline)
	defer deviceCancel()
	if err := answerOutcome(deviceCtx, queue, enrolment, commandUUID, "Error"); err != nil {
		t.Fatalf("the device's result waited for a notification lock: %v", err)
	}
	if got, want := readOutcomeState(ctx, t, pool, queueID), (outcomeState{Records: 1, Intents: 1, Event: "mdm.command.failed"}); got != want {
		t.Fatalf("outcome before its consumer ran = %+v, want %+v", got, want)
	}
	if err := holder.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	drain, _ := newOutcomeDrain(t, pool)
	drain(ctx)
	if got, want := readOutcomeState(ctx, t, pool, queueID), (outcomeState{Records: 1, Deliveries: 1, Event: "mdm.command.failed"}); got != want {
		t.Fatalf("outcome after its consumer ran = %+v, want %+v", got, want)
	}
}

// The outcome commits with the result that caused it: an observer error leaves
// nothing, and the device's retry leaves one of each.
func TestMDMCommandOutcomeCommitsOnlyWithItsResult(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	subscribeOutcomes(ctx, t, pool)
	enrolment := seedQueueEnrolment(ctx, t, h, "outcome-atomic")
	observerErr := errors.New("synthetic observer failure")
	fail := true
	queue := NewPostgresQueue(pool, func(context.Context, pgx.Tx, *mdmboundary.TargetMutationScope, uuid.UUID, Result) error {
		if fail {
			return observerErr
		}
		return nil
	})
	commandUUID, queueID := fetchOutcomeCommand(ctx, t, queue, enrolment)
	if err := answerOutcome(ctx, queue, enrolment, commandUUID, "Acknowledged"); !errors.Is(err, observerErr) {
		t.Fatalf("result with a failing observer = %v", err)
	}
	if got := readOutcomeState(ctx, t, pool, queueID); got != (outcomeState{}) {
		t.Fatalf("a rolled back result left %+v", got)
	}
	fail = false
	if err := answerOutcome(ctx, queue, enrolment, commandUUID, "Acknowledged"); err != nil {
		t.Fatal(err)
	}
	if got, want := readOutcomeState(ctx, t, pool, queueID), (outcomeState{Records: 1, Intents: 1, Event: "mdm.command.completed"}); got.Records != want.Records || got.Intents != want.Intents || got.Event != want.Event {
		t.Fatalf("retried result left %+v, want %+v", got, want)
	}
	drain, sender := newOutcomeDrain(t, pool)
	drain(ctx)
	if got, want := readOutcomeState(ctx, t, pool, queueID), (outcomeState{Records: 1, Deliveries: 1, Event: "mdm.command.completed"}); got != want {
		t.Fatalf("drained outcome = %+v, want %+v", got, want)
	}
	if sent := sender.sent.Load(); sent != 1 {
		t.Fatalf("sent %d messages for one outcome", sent)
	}
}

// A device that answers Error after it already acknowledged the command changes
// nothing: the outcome was published when the command became terminal, and the
// late answer queues no second event under either outcome.
func TestMDMCommandLateErrorAfterAcknowledgedPublishesNothing(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	completed, failed := subscribeOutcomes(ctx, t, pool)
	enrolment := seedQueueEnrolment(ctx, t, h, "outcome-late")
	queue := NewPostgresQueue(pool)
	commandUUID, queueID := fetchOutcomeCommand(ctx, t, queue, enrolment)
	for _, status := range []string{"Acknowledged", "Error"} {
		if err := answerOutcome(ctx, queue, enrolment, commandUUID, status); err != nil {
			t.Fatalf("answer %s = %v", status, err)
		}
	}
	var state string
	if err := pool.QueryRow(ctx, `SELECT state FROM mdm_enrolment_queue WHERE id=$1`, queueID).Scan(&state); err != nil || state != string(StateAcknowledged) {
		t.Fatalf("queue state = %q (%v), want it still acknowledged", state, err)
	}
	if got := readOutcomeState(ctx, t, pool, queueID); got.Records != 1 || got.Intents != 1 || got.Event != "mdm.command.completed" {
		t.Fatalf("after a late Error the outcome = %+v, want the one completed event", got)
	}
	drain, sender := newOutcomeDrain(t, pool)
	drain(ctx)
	var onCompleted, onFailed int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE subscription_id=$2), count(*) FILTER (WHERE subscription_id=$3) FROM notification_deliveries WHERE event_record_id=$1`, queueID, completed, failed).Scan(&onCompleted, &onFailed); err != nil || onCompleted != 1 || onFailed != 0 {
		t.Fatalf("deliveries completed=%d failed=%d (%v), want only the completed one", onCompleted, onFailed, err)
	}
	if sent := sender.sent.Load(); sent != 1 {
		t.Fatalf("sent %d messages for one outcome", sent)
	}
}
