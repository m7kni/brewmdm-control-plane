package notification

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

func TestWebhookV2CarriesSubjectAndTheEventRecordIsReadable(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	_, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "webhook", URL: "https://hooks.example.test/x", SigningKey: "synthetic-signing-key"}, OperationCompleted)
	operation, device, record := uuid.NewString(), uuid.NewString(), uuid.NewString()
	if err := f.service.PublishSubject(ctx, OperationCompleted, record, &Ref{Kind: SubjectOperation, ID: operation}, &Ref{Kind: SubjectDevice, ID: device}); err != nil {
		t.Fatal(err)
	}
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record)); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		SchemaVersion int    `json:"schemaVersion"`
		EventType     string `json:"eventType"`
		OccurredAt    string `json:"occurredAt"`
		Subject       Ref    `json:"subject"`
		Related       Ref    `json:"related"`
		ConsoleURL    string `json:"consoleUrl"`
	}
	if err := json.Unmarshal(f.sender.body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.SchemaVersion != 2 || payload.EventType != "operation.completed" || payload.Subject != (Ref{Kind: "operation", ID: operation}) || payload.Related != (Ref{Kind: "device", ID: device}) || payload.OccurredAt == "" || !strings.HasSuffix(payload.ConsoleURL, "recordId="+record) {
		t.Fatalf("v2 body=%s", f.sender.body)
	}
	if string(f.sender.hook.Key) != "synthetic-signing-key" {
		t.Fatal("webhook was not signed with its sink key")
	}

	const origin = "https://console.example.test"
	view, err := f.service.EventRecord(ctx, f.session, record, origin)
	if err != nil || view.EventType != OperationCompleted || view.Subject == nil || view.Subject.ID != operation || view.Related == nil || view.Related.ID != device {
		t.Fatalf("EventRecord()=%+v err=%v", view, err)
	}
	if _, err := f.service.EventRecord(ctx, f.session, uuid.NewString(), origin); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown record err=%v", err)
	}
	auditor := seedNotificationUser(ctx, t, f.harness, "auditor")
	if _, err := f.service.EventRecord(ctx, auditor, record, origin); !errors.Is(err, ErrForbidden) {
		t.Fatalf("session without the capability read the record: err=%v", err)
	}
	if err := f.service.PublishSubject(ctx, OperationCompleted, uuid.NewString(), &Ref{Kind: "bogus", ID: operation}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bogus subject kind err=%v", err)
	}
}

func TestPublishWithoutSubjectLeavesReadableRecord(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	const origin = "https://console.example.test"
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.EventRecord(ctx, f.session, record, origin); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unsubscribed event read: %v", err)
	}
	_, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "webhook", URL: "https://hooks.example.test/x", SigningKey: "synthetic-signing-key"}, OperationFailed)
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record)); err != nil {
		t.Fatal(err)
	}
	var payload struct {
		ConsoleURL string    `json:"consoleUrl"`
		OccurredAt time.Time `json:"occurredAt"`
	}
	if err := json.Unmarshal(f.sender.body, &payload); err != nil {
		t.Fatal(err)
	}
	view, err := f.service.EventRecord(ctx, f.session, record, origin)
	if err != nil {
		t.Fatalf("read linked event without a subject: %v", err)
	}
	if view.ID != record || view.EventType != OperationFailed || view.Subject != nil || view.Related != nil || !view.OccurredAt.Equal(payload.OccurredAt) || !strings.HasSuffix(payload.ConsoleURL, "/settings/notifications?recordId="+view.ID) {
		t.Fatalf("event record %+v does not match delivery %+v", view, payload)
	}
}

// failDelivery publishes one event and fails its delivery on the last allowed
// attempt, which is what makes it a failed delivery.
func failDelivery(ctx context.Context, t *testing.T, f *automationFixture, subscription SubscriptionView, attempts int) {
	t.Helper()
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	delivery := deliveryFor(subscription, record)
	delivery.Attempts = attempts
	if err := f.dispatcher.Dispatch(ctx, delivery); err == nil {
		t.Fatal("failing delivery succeeded")
	}
}

func sinkState(ctx context.Context, t *testing.T, f *automationFixture, sink SinkView) (failures int, paused bool) {
	t.Helper()
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT consecutive_failures,paused_at IS NOT NULL FROM notification_sinks WHERE id=$1`, sink.ID).Scan(&failures, &paused); err != nil {
		t.Fatal(err)
	}
	return failures, paused
}

func TestSinkPausesOnlyAfterSustainedFailedDeliveriesAndReportsDrops(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	limits, err := outbox.NotificationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "slack", URL: "https://hooks.example.test/slack"}, OperationFailed)
	f.sender.err = errors.New("synthetic failure")
	pool := f.harness.ApplicationPool()

	// An attempt that may still be retried is not a failed delivery.
	for range 3 * limits.PauseAfterFailedDeliveries {
		failDelivery(ctx, t, f, subscription, limits.MaximumAttempts-1)
	}
	if failures, paused := sinkState(ctx, t, f, sink); failures != 0 || paused {
		t.Fatalf("retryable attempts counted: failures=%d paused=%t", failures, paused)
	}

	// The count alone does not pause: the run must also have lasted the span.
	for range limits.PauseAfterFailedDeliveries + 2 {
		failDelivery(ctx, t, f, subscription, limits.MaximumAttempts)
	}
	failures, paused := sinkState(ctx, t, f, sink)
	if failures != limits.PauseAfterFailedDeliveries+2 || paused {
		t.Fatalf("count reached inside the span: failures=%d paused=%t", failures, paused)
	}
	if _, err := pool.Exec(ctx, `UPDATE notification_sinks SET failure_run_started_at=clock_timestamp()-$2::double precision*interval '1 second' WHERE id=$1`, sink.ID, limits.PauseAfter.Seconds()+60); err != nil {
		t.Fatal(err)
	}
	failDelivery(ctx, t, f, subscription, limits.MaximumAttempts)
	if _, paused := sinkState(ctx, t, f, sink); !paused {
		t.Fatal("sustained failure did not pause the sink")
	}
	listed, err := f.service.ListSinks(ctx, f.session)
	if err != nil || len(listed) != 1 || listed[0].PausedAt == nil || listed[0].DroppedWhilePaused != 0 {
		t.Fatalf("paused sink projection=%+v err=%v", listed, err)
	}

	// Events published while paused are skipped, each with a drop receipt.
	f.sender.err, f.sender.body = nil, nil
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	var queued, drops int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1`, record).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("paused sink queued %d deliveries err=%v", queued, err)
	}
	// An already queued delivery is refused and also leaves a receipt.
	stale := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, uuid.New(), subscription.ID, stale); err != nil {
		t.Fatal(err)
	}
	// Recording the drop ends the delivery: no error, so the outbox does not retry it.
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, stale)); err != nil || f.sender.body != nil {
		t.Fatalf("paused sink delivery: err=%v body=%s, want a terminal drop", err, f.sender.body)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_paused_drops WHERE sink_id=$1`, sink.ID).Scan(&drops); err != nil || drops != 2 {
		t.Fatalf("drop receipts=%d err=%v, want 2", drops, err)
	}
	if failures, _ := sinkState(ctx, t, f, sink); failures != limits.PauseAfterFailedDeliveries+3 {
		t.Fatalf("paused refusals changed the failure count: %d", failures)
	}
	if listed, err = f.service.ListSinks(ctx, f.session); err != nil || listed[0].DroppedWhilePaused != 2 {
		t.Fatalf("listed drops=%+v err=%v", listed, err)
	}

	auditor := seedNotificationUser(ctx, t, f.harness, "auditor")
	if _, err := f.service.ResumeSink(ctx, auditor, sink.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("resume without the capability err=%v", err)
	}
	if _, err := f.service.ResumeSink(ctx, f.session, uuid.NewString()); !errors.Is(err, ErrInvalid) {
		t.Fatalf("resume of unknown sink err=%v", err)
	}
	resumed, err := f.service.ResumeSink(ctx, f.session, sink.ID)
	if err != nil || resumed.DroppedWhilePaused != 2 {
		t.Fatalf("resume=%+v err=%v, want 2 dropped", resumed, err)
	}
	next := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, next); err != nil {
		t.Fatal(err)
	}
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, next)); err != nil || f.sender.body == nil {
		t.Fatalf("resumed sink did not deliver: err=%v", err)
	}
	if failures, paused := sinkState(ctx, t, f, sink); failures != 0 || paused {
		t.Fatalf("resume left failures=%d paused=%t", failures, paused)
	}
	var audits int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_audit_events WHERE action='sink-resumed' AND sink_id=$1`, sink.ID).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("resume audit rows=%d err=%v", audits, err)
	}
	// Resuming a sink that is not paused is a no-op with no audit row.
	if _, err := f.service.ResumeSink(ctx, f.session, sink.ID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_audit_events WHERE action='sink-resumed'`).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("resume of an unpaused sink wrote an audit row: %d err=%v", audits, err)
	}
}

func TestSuccessEndsTheFailureRun(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	limits, _ := outbox.NotificationLimitsV1()
	sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "slack", URL: "https://hooks.example.test/slack"}, OperationFailed)
	f.sender.err = errors.New("synthetic failure")
	failDelivery(ctx, t, f, subscription, limits.MaximumAttempts)
	if failures, _ := sinkState(ctx, t, f, sink); failures != 1 {
		t.Fatalf("failures=%d", failures)
	}
	f.sender.err = nil
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record)); err != nil {
		t.Fatal(err)
	}
	var started *time.Time
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT failure_run_started_at FROM notification_sinks WHERE id=$1`, sink.ID).Scan(&started); err != nil || started != nil {
		t.Fatalf("run start survived a success: %v err=%v", started, err)
	}
	if failures, _ := sinkState(ctx, t, f, sink); failures != 0 {
		t.Fatalf("failures=%d after success", failures)
	}
}

// Another instance can pause the sink between a send and its success record.
// The success must still be recorded as delivered and must leave the pause and
// failure state alone until an explicit resume.
func TestSuccessOnASinkPausedMidSendKeepsThePauseAndRecordsTheDelivery(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	pool := f.harness.ApplicationPool()
	sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "slack", URL: "https://hooks.example.test/slack"}, OperationFailed)
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	f.sender.afterSend = func() {
		if _, err := pool.Exec(ctx, `UPDATE notification_sinks SET paused_at=clock_timestamp(),failure_run_started_at=clock_timestamp()-interval '2 hours',consecutive_failures=10 WHERE id=$1`, sink.ID); err != nil {
			t.Error(err)
		}
	}
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, record)); err != nil {
		t.Fatalf("a success on a concurrently paused sink failed: %v", err)
	}
	var delivered bool
	if err := pool.QueryRow(ctx, `SELECT delivered_at IS NOT NULL FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, subscription.ID, record).Scan(&delivered); err != nil || !delivered {
		t.Fatalf("delivered=%t err=%v", delivered, err)
	}
	var failures int
	var paused, started bool
	if err := pool.QueryRow(ctx, `SELECT consecutive_failures,paused_at IS NOT NULL,failure_run_started_at IS NOT NULL FROM notification_sinks WHERE id=$1`, sink.ID).Scan(&failures, &paused, &started); err != nil {
		t.Fatal(err)
	}
	if failures != 10 || !paused || !started {
		t.Fatalf("success changed the paused sink: failures=%d paused=%t run=%t", failures, paused, started)
	}
}

// A paused-drop receipt is terminal: replaying the source event after a resume
// must not queue the dropped event again.
// A process can stop after recording the outcome and before marking the
// outbox row delivered. A new worker must honour that outcome on replay.
func TestNotificationReplayAfterCommittedOutcome(t *testing.T) {
	t.Parallel()
	for _, paused := range []bool{false, true} {
		name := "sent"
		if paused {
			name = "dropped while paused"
		}
		t.Run(name, func(t *testing.T) {
			ctx, f := newAutomationFixture(t)
			pool := f.harness.ApplicationPool()
			sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "webhook", URL: "https://hooks.example.test/x", SigningKey: "synthetic-signing-key"}, OperationFailed)
			record := uuid.NewString()
			if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
				t.Fatal(err)
			}
			if paused {
				if _, err := pool.Exec(ctx, `UPDATE notification_sinks SET paused_at=clock_timestamp(),failure_run_started_at=clock_timestamp()-interval '2 hours',consecutive_failures=10 WHERE id=$1`, sink.ID); err != nil {
					t.Fatal(err)
				}
			}
			delivery := deliveryFor(subscription, record)
			delivery.Attempts = 1
			if err := f.dispatcher.Dispatch(ctx, delivery); err != nil || (f.sender.body == nil) != paused {
				t.Fatalf("first attempt sent=%t, err=%v", f.sender.body != nil, err)
			}
			if paused {
				if _, err := f.service.ResumeSink(ctx, f.session, sink.ID); err != nil {
					t.Fatal(err)
				}
			}
			// Leave only the expired claim, as after process loss.
			if _, err := pool.Exec(ctx, `UPDATE outbox_events SET attempts=1,lease_generation=1,lease_until=clock_timestamp()-interval '1 second' WHERE topic='notification.delivery-requested'`); err != nil {
				t.Fatal(err)
			}
			replay := &recordingWebhookSender{}
			dispatcher := &Dispatcher{pool: pool, cipher: f.dispatcher.cipher, sender: replay, publicOrigin: f.dispatcher.publicOrigin}
			drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, dispatcher, notificationTelemetry{})
			if err != nil {
				t.Fatal(err)
			}
			if processed, err := drainer.ProcessOne(ctx); err != nil || !processed {
				t.Fatalf("ProcessOne() = %t, %v", processed, err)
			}
			var done bool
			if err := pool.QueryRow(ctx, `SELECT delivered_at IS NOT NULL AND attempts=2 FROM outbox_events WHERE topic='notification.delivery-requested'`).Scan(&done); err != nil || !done {
				t.Fatalf("replayed outbox row settled=%t, err=%v", done, err)
			}
			if replay.body != nil {
				t.Fatal("worker sent a webhook after the outcome was already recorded")
			}
		})
	}
}

func TestReplayAfterPausedDropAndResumeQueuesNothing(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	pool := f.harness.ApplicationPool()
	sink, _ := f.subscribedSink(ctx, t, SinkInput{Kind: "slack", URL: "https://hooks.example.test/slack"}, OperationFailed)
	if _, err := pool.Exec(ctx, `UPDATE notification_sinks SET paused_at=clock_timestamp(),failure_run_started_at=clock_timestamp()-interval '2 hours',consecutive_failures=10 WHERE id=$1`, sink.ID); err != nil {
		t.Fatal(err)
	}
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE notification_sinks SET paused_at=NULL,consecutive_failures=0,failure_run_started_at=NULL WHERE id=$1`, sink.ID); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	var queued, drops int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1`, record).Scan(&queued); err != nil || queued != 0 {
		t.Fatalf("replay queued %d deliveries err=%v", queued, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_paused_drops WHERE sink_id=$1 AND event_record_id=$2`, sink.ID, record).Scan(&drops); err != nil || drops != 1 {
		t.Fatalf("drop receipts=%d err=%v", drops, err)
	}
}

// A delivery already queued when its sink pauses must end at the drop receipt:
// the outbox must not retry it, or it could be sent after a resume.
func TestPausedDropEndsTheOutboxDeliveryAndReceiptFailureStaysRetryable(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	pool := f.harness.ApplicationPool()
	sink, subscription := f.subscribedSink(ctx, t, SinkInput{Kind: "slack", URL: "https://hooks.example.test/slack"}, OperationFailed)
	record := uuid.NewString()
	if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE notification_sinks SET paused_at=clock_timestamp(),failure_run_started_at=clock_timestamp()-interval '2 hours',consecutive_failures=10 WHERE id=$1`, sink.ID); err != nil {
		t.Fatal(err)
	}
	drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, f.dispatcher, notificationTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	if processed, err := drainer.ProcessOne(ctx); err != nil || !processed {
		t.Fatalf("ProcessOne() = %t, %v", processed, err)
	}
	var delivered, dead bool
	var attempts int
	if err := pool.QueryRow(ctx, `SELECT delivered_at IS NOT NULL, dead_lettered_at IS NOT NULL, attempts FROM outbox_events WHERE topic='notification.delivery-requested'`).Scan(&delivered, &dead, &attempts); err != nil {
		t.Fatal(err)
	}
	if !delivered || dead || attempts != 1 || f.sender.body != nil {
		t.Fatalf("outbox delivered=%t dead=%t attempts=%d sent=%s, want one terminal attempt and nothing sent", delivered, dead, attempts, f.sender.body)
	}
	var drops int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_paused_drops WHERE sink_id=$1 AND event_record_id=$2`, sink.ID, record).Scan(&drops); err != nil || drops != 1 {
		t.Fatalf("drop receipts=%d err=%v", drops, err)
	}

	// If the receipt cannot be written the delivery stays retryable.
	other := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, uuid.New(), subscription.ID, other); err != nil {
		t.Fatal(err)
	}
	if _, err := f.harness.MigrationPool().Exec(ctx, `ALTER TABLE notification_paused_drops RENAME TO notification_paused_drops_away`); err != nil {
		t.Fatal(err)
	}
	if err := f.dispatcher.Dispatch(ctx, deliveryFor(subscription, other)); err == nil {
		t.Fatal("a failed receipt write ended the delivery")
	}
}

func TestBatchSubscriptionScopesDeliveryAndKeepsRecipientsSealed(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	pool := f.harness.ApplicationPool()
	groups := []string{uuid.NewString(), uuid.NewString()}
	for _, group := range groups {
		if _, err := pool.Exec(ctx, `WITH created AS (INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,now(),now()) RETURNING *)
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) SELECT id,current_revision,name,$4,created_by_user_id,created_at FROM created`, group, group, f.session.UserID, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	sink, err := f.service.CreateSink(ctx, f.session, SinkInput{Kind: "email", Recipient: "first@example.test, second@example.org"})
	if err != nil {
		t.Fatal(err)
	}
	sinks, err := f.service.ListSinks(ctx, f.session)
	if err != nil || len(sinks) != 1 || sinks[0].Destination != "••••@example.test, ••••@example.org" {
		t.Fatalf("masked destinations: %+v, %v", sinks, err)
	}
	events := []EventType{GroupMemberJoined, GroupMemberLeft}
	views, err := f.service.SubscribeBatch(ctx, f.session, BatchSubscriptionInput{SinkID: sink.ID, EventTypes: events, GroupIDs: groups})
	if err != nil || len(views) != 2 {
		t.Fatalf("subscription batch: %+v, %v", views, err)
	}
	for i, event := range events {
		for _, group := range append(groups, uuid.NewString()) {
			record := uuid.NewString()
			if err := f.service.PublishSubject(ctx, event, record, &Ref{Kind: SubjectGroup, ID: group}, nil); err != nil {
				t.Fatal(err)
			}
			var delivered bool
			if err := pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2)", views[i].ID, record).Scan(&delivered); err != nil {
				t.Fatal(err)
			}
			if delivered != (group == groups[0] || group == groups[1]) {
				t.Fatalf("%s for %s queued=%t", event, group, delivered)
			}
		}
	}
	if _, err := pool.Exec(ctx, "DELETE FROM notification_subscription_groups WHERE subscription_id=$1", views[0].ID); err != nil {
		t.Fatal(err)
	}
	record := uuid.NewString()
	if err := f.service.PublishSubject(ctx, events[0], record, &Ref{Kind: SubjectGroup, ID: groups[0]}, nil); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1", record).Scan(&count); err != nil || count != 0 {
		t.Fatalf("empty group scope queued %d deliveries: %v", count, err)
	}
}

func TestAcceptedDeliverySurvivesCancellationBeforeReceipt(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"webhook", "email"} {
		t.Run(kind, func(t *testing.T) {
			ctx, f := newAutomationFixture(t)
			sendCtx, cancel := context.WithCancel(ctx)
			defer cancel()
			calls := 0
			accepted := func() { calls++; cancel() }
			sink := SinkInput{Kind: "webhook", URL: "https://hooks.example.test/x", SigningKey: "synthetic-signing-key"}
			f.sender.afterSend = accepted
			if kind == "email" {
				sink = SinkInput{Kind: "email", Recipient: "recipient@example.test"}
				f.dispatcher.emailSender = acceptedEmail{accepted}
			}
			_, sub := f.subscribedSink(ctx, t, sink, OperationFailed)
			record := uuid.NewString()
			if _, err := f.harness.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, record, uuid.New(), uuid.NewString()); err != nil {
				t.Fatal(err)
			}
			if err := f.service.Publish(ctx, OperationFailed, record); err != nil {
				t.Fatal(err)
			}
			d := deliveryFor(sub, record)
			d.Attempts = 1
			if err := f.dispatcher.Dispatch(sendCtx, d); err != nil {
				t.Errorf("accepted send: %v", err)
			}
			d.Attempts = 2
			if err := f.dispatcher.Dispatch(ctx, d); err != nil {
				t.Fatal(err)
			}
			if calls != 1 {
				t.Fatalf("accepted %d sends after replay, want one", calls)
			}
			var delivered bool
			if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL AND failed_at IS NULL FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, sub.ID, record).Scan(&delivered); err != nil || !delivered {
				t.Fatalf("delivered=%v: %v", delivered, err)
			}
		})
	}
}

type acceptedEmail struct{ accepted func() }

func (s acceptedEmail) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	s.accepted()
	return email.Receipt{Queued: message.To}, nil
}
