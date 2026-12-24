package outbox_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestPostgresAuditWakeupSinkPublishesClosedNotificationAndReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	delivery := seedAuditOutboxDelivery(ctx, t, harness.ApplicationPool())
	listener := listenForAuditWakeups(ctx, t, harness.ApplicationPool())

	sink, err := outbox.NewPostgresAuditWakeupSink(harness.ApplicationPool())
	if err != nil {
		t.Fatalf("NewPostgresAuditWakeupSink() error = %v", err)
	}
	if err := sink.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("Dispatch() error = %v", err)
	}

	notification := waitForAuditWakeup(t, listener)
	if notification.Channel != outbox.AuditWakeupChannel {
		t.Fatalf("notification channel = %q, want %q", notification.Channel, outbox.AuditWakeupChannel)
	}
	var payload struct {
		DeliveryID   string `json:"deliveryId"`
		AuditEventID string `json:"auditEventId"`
	}
	if err := json.Unmarshal([]byte(notification.Payload), &payload); err != nil {
		t.Fatalf("decode notification payload: %v", err)
	}
	if payload.DeliveryID != delivery.ID || payload.AuditEventID != delivery.AuditEventID {
		t.Fatalf("notification payload = %#v, want delivery %#v", payload, delivery)
	}

	var topic string
	var auditEventID string
	var notifiedAt time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT topic, audit_event_id, notified_at FROM outbox_delivery_receipts WHERE delivery_id = $1`, delivery.ID).Scan(&topic, &auditEventID, &notifiedAt); err != nil {
		t.Fatalf("read delivery receipt: %v", err)
	}
	if topic != string(outbox.TopicAuditEventRecorded) || auditEventID != delivery.AuditEventID || notifiedAt.IsZero() {
		t.Fatalf("delivery receipt topic=%q audit=%q notified=%s", topic, auditEventID, notifiedAt)
	}
}

func TestPostgresAuditWakeupSinkSuppressesExactReplayNotification(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	delivery := seedAuditOutboxDelivery(ctx, t, harness.ApplicationPool())
	listener := listenForAuditWakeups(ctx, t, harness.ApplicationPool())
	sink, err := outbox.NewPostgresAuditWakeupSink(harness.ApplicationPool())
	if err != nil {
		t.Fatalf("NewPostgresAuditWakeupSink() error = %v", err)
	}

	if err := sink.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("first Dispatch() error = %v", err)
	}
	waitForAuditWakeup(t, listener)
	if err := sink.Dispatch(ctx, delivery); err != nil {
		t.Fatalf("replayed Dispatch() error = %v", err)
	}
	assertNoAuditWakeup(t, listener)

	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_delivery_receipts WHERE delivery_id = $1`, delivery.ID).Scan(&receipts); err != nil {
		t.Fatalf("count replay receipts: %v", err)
	}
	if receipts != 1 {
		t.Fatalf("replay receipts = %d, want one", receipts)
	}
}

func TestPostgresAuditWakeupSinkRollbackPublishesNothingAndLeavesNoReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	delivery := seedAuditOutboxDelivery(ctx, t, harness.ApplicationPool())
	listener := listenForAuditWakeups(ctx, t, harness.ApplicationPool())
	sink, err := outbox.NewPostgresAuditWakeupSink(harness.ApplicationPool())
	if err != nil {
		t.Fatalf("NewPostgresAuditWakeupSink() error = %v", err)
	}

	wantRollback := errors.New("rollback audit wakeup")
	err = store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := sink.Publish(ctx, tx, delivery); err != nil {
			return err
		}
		return wantRollback
	})
	if !errors.Is(err, wantRollback) {
		t.Fatalf("rolled back Publish() error = %v", err)
	}
	assertNoAuditWakeup(t, listener)

	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_delivery_receipts WHERE delivery_id = $1`, delivery.ID).Scan(&receipts); err != nil {
		t.Fatalf("count rolled back receipts: %v", err)
	}
	if receipts != 0 {
		t.Fatalf("rolled back receipts = %d, want zero", receipts)
	}
}

func TestPostgresAuditWakeupSinkRejectsMissingAuditSource(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	delivery := outbox.Delivery{ID: uuid.NewString(), Topic: outbox.TopicAuditEventRecorded, AuditEventID: uuid.NewString()}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO outbox_events (id, topic, payload, created_at, available_at)
VALUES ($1, 'audit.event-recorded', jsonb_build_object('auditEventId', $2::text), clock_timestamp(), clock_timestamp())`, delivery.ID, delivery.AuditEventID); err != nil {
		t.Fatalf("seed orphaned outbox event: %v", err)
	}
	listener := listenForAuditWakeups(ctx, t, harness.ApplicationPool())
	sink, err := outbox.NewPostgresAuditWakeupSink(harness.ApplicationPool())
	if err != nil {
		t.Fatalf("NewPostgresAuditWakeupSink() error = %v", err)
	}

	if err := sink.Dispatch(ctx, delivery); !errors.Is(err, outbox.ErrAuditWakeupUnavailable) {
		t.Fatalf("Dispatch() missing audit error = %v, want unavailable", err)
	}
	assertNoAuditWakeup(t, listener)
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM outbox_delivery_receipts`).Scan(&receipts); err != nil {
		t.Fatalf("count invalid delivery receipts: %v", err)
	}
	if receipts != 0 {
		t.Fatalf("invalid delivery receipts = %d, want zero", receipts)
	}
}

func TestDrainerCommitsAuditWakeupBeforeFencedCompletion(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startOutboxSchema(t)
	delivery := seedAuditOutboxDelivery(ctx, t, harness.ApplicationPool())
	listener := listenForAuditWakeups(ctx, t, harness.ApplicationPool())
	sink, err := outbox.NewPostgresAuditWakeupSink(harness.ApplicationPool())
	if err != nil {
		t.Fatalf("NewPostgresAuditWakeupSink() error = %v", err)
	}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: time.Second,
	}, sink, &recordingTelemetry{})
	if err != nil {
		t.Fatalf("NewDrainer() error = %v", err)
	}

	processed, err := drainer.ProcessOne(ctx)
	if err != nil || !processed {
		t.Fatalf("ProcessOne() processed=%t error=%v", processed, err)
	}
	notification := waitForAuditWakeup(t, listener)
	if notification.Channel != outbox.AuditWakeupChannel {
		t.Fatalf("notification channel = %q", notification.Channel)
	}
	var delivered bool
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT delivered_at IS NOT NULL,
    (SELECT count(*) FROM outbox_delivery_receipts WHERE delivery_id = $1)
FROM outbox_events WHERE id = $1`, delivery.ID).Scan(&delivered, &receipts); err != nil {
		t.Fatalf("read drained wakeup: %v", err)
	}
	if !delivered || receipts != 1 {
		t.Fatalf("drained wakeup delivered=%t receipts=%d", delivered, receipts)
	}
}

func seedAuditOutboxDelivery(ctx context.Context, t *testing.T, pool *pgxpool.Pool) outbox.Delivery {
	t.Helper()
	auditEventID := uuid.NewString()
	deliveryID := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO audit_events (id, event_type, occurred_at, data)
VALUES ($1, 'foundation.started', clock_timestamp(), '{}'::jsonb)`, auditEventID); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO outbox_events (id, topic, payload, created_at, available_at)
VALUES ($1, 'audit.event-recorded', jsonb_build_object('auditEventId', $2::text), clock_timestamp(), clock_timestamp())`, deliveryID, auditEventID); err != nil {
		t.Fatalf("seed outbox event: %v", err)
	}
	return outbox.Delivery{ID: deliveryID, Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditEventID}
}

func listenForAuditWakeups(ctx context.Context, t *testing.T, pool *pgxpool.Pool) *pgxpool.Conn {
	t.Helper()
	connection, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatalf("acquire listener connection: %v", err)
	}
	if _, err := connection.Exec(ctx, "LISTEN brewmdm_audit_event_recorded_v1"); err != nil {
		connection.Release()
		t.Fatalf("listen for audit wakeups: %v", err)
	}
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _ = connection.Exec(cleanupCtx, "UNLISTEN *")
		connection.Release()
	})
	return connection
}

func waitForAuditWakeup(t *testing.T, connection *pgxpool.Conn) *pgconn.Notification {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	notification, err := connection.Conn().WaitForNotification(waitCtx)
	if err != nil {
		t.Fatalf("wait for audit wakeup: %v", err)
	}
	return notification
}

func assertNoAuditWakeup(t *testing.T, connection *pgxpool.Conn) {
	t.Helper()
	waitCtx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if notification, err := connection.Conn().WaitForNotification(waitCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected replay notification %#v error=%v", notification, err)
	}
}
