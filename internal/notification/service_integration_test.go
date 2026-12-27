package notification

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

func TestManageSinksProjectsHealthAuditsMutationsAndTestFire(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	pool := harness.ApplicationPool()
	session := seedNotificationOwner(ctx, t, harness)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tester := &recordingSinkTester{}
	if err := service.SetSinkTester(tester); err != nil {
		t.Fatal(err)
	}
	sink, err := service.CreateSink(ctx, session, SinkInput{Kind: "slack", URL: "https://hooks.example.test/fixture"})
	if err != nil {
		t.Fatal(err)
	}
	subscription, err := service.Subscribe(ctx, session, SubscriptionInput{SinkID: sink.ID, EventType: OperationFailed})
	if err != nil {
		t.Fatal(err)
	}
	succeeded, failed := time.Now().UTC().Add(-time.Hour), time.Now().UTC()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at,delivered_at) VALUES($1,$2,$3,$4,$4)`, uuid.New(), subscription.ID, uuid.New(), succeeded); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at,failed_at) VALUES($1,$2,$3,$4,$4)`, uuid.New(), subscription.ID, uuid.New(), failed); err != nil {
		t.Fatal(err)
	}
	sinks, err := service.ListSinks(ctx, session)
	if err != nil || len(sinks) != 1 || sinks[0].Destination != "hooks.example.test" || sinks[0].LastSuccessAt == nil || sinks[0].LastFailureAt == nil {
		t.Fatalf("ListSinks()=%+v error=%v", sinks, err)
	}
	subscriptions, err := service.ListSubscriptions(ctx, session)
	if err != nil || len(subscriptions) != 1 || subscriptions[0].EventType != OperationFailed {
		t.Fatalf("ListSubscriptions()=%+v error=%v", subscriptions, err)
	}
	updated, err := service.UpdateSink(ctx, session, sink.ID, SinkInput{Kind: "email", Recipient: "recipient@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !updated.CreatedAt.Equal(sink.CreatedAt) {
		t.Fatalf("updated createdAt=%s want original %s", updated.CreatedAt, sink.CreatedAt)
	}
	if err := service.Publish(ctx, OperationFailed, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	result, err := service.TestSink(ctx, session, sink.ID)
	if err != nil || result.Outcome != "succeeded" || tester.sinkID.String() != sink.ID {
		t.Fatalf("TestSink()=%+v tester=%s error=%v", result, tester.sinkID, err)
	}
	if err := service.DeleteSubscription(ctx, session, subscription.ID); err != nil {
		t.Fatal(err)
	}
	var pending int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested'`).Scan(&pending); err != nil || pending != 0 {
		t.Fatalf("pending notification deliveries=%d error=%v", pending, err)
	}
	if err := service.DeleteSink(ctx, session, sink.ID); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `SELECT action FROM notification_audit_events ORDER BY occurred_at,id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var actions []string
	for rows.Next() {
		var action string
		if err := rows.Scan(&action); err != nil {
			t.Fatal(err)
		}
		actions = append(actions, action)
	}
	want := []string{"sink-created", "subscription-created", "sink-updated", "sink-test-fired", "subscription-deleted", "sink-deleted"}
	if strings.Join(actions, ",") != strings.Join(want, ",") {
		t.Fatalf("audit actions=%v want=%v", actions, want)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_audit_events(action,actor_user_id,occurred_at) VALUES('sink-updated',$1,clock_timestamp())`, session.UserID); err == nil {
		t.Fatal("notification audit accepted a sink action without exactly one sink target")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_audit_events(action,actor_user_id,sink_id,subscription_id,occurred_at) VALUES('sink-updated',$1,$2,$3,clock_timestamp())`, session.UserID, uuid.New(), uuid.New()); err == nil {
		t.Fatal("notification audit accepted both sink and subscription targets")
	}
}

type recordingSinkTester struct{ sinkID uuid.UUID }

func (tester *recordingSinkTester) TestSink(_ context.Context, sinkID uuid.UUID) error {
	tester.sinkID = sinkID
	return nil
}

func seedNotificationOwner(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	return seedNotificationUser(ctx, t, harness, "owner")
}

func seedNotificationUser(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	token, csrf := sha256.Sum256([]byte("token-"+sessionID)), sha256.Sum256([]byte("csrf-"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp()+make_interval(secs=>$5),clock_timestamp()+make_interval(secs=>$6))`, sessionID, userID, token[:], csrf[:], int64(browserauth.BrowserAuthGeneralSessionIdleLifetimeSeconds), int64(browserauth.BrowserAuthGeneralSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func TestPublishPersistsOneSafeOutboxIntentAndCoalesces(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink, subscription, record := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, subscription, sink, owner); err != nil {
		t.Fatal(err)
	}
	service := &Service{pool: pool}
	if err := service.Publish(ctx, OperationFailed, record.String()); err != nil {
		t.Fatalf("first Publish: %v", err)
	}
	if err := service.Publish(ctx, OperationFailed, record.String()); err != nil {
		t.Fatalf("second Publish: %v", err)
	}
	var deliveries, intents, admitted int
	var payload []byte
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2),(SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested'),(SELECT payload FROM outbox_events WHERE topic='notification.delivery-requested'),(SELECT sum(delivered_count) FROM notification_delivery_rate_windows)`, subscription, record).Scan(&deliveries, &intents, &payload, &admitted); err != nil {
		t.Fatal(err)
	}
	if deliveries != 1 || intents != 1 || admitted != 1 {
		t.Fatalf("deliveries=%d intents=%d admitted=%d, want exactly one each", deliveries, intents, admitted)
	}
	var decoded map[string]any
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded) != 2 || decoded["subscriptionId"] != subscription.String() || decoded["eventRecordId"] != record.String() {
		t.Fatalf("payload=%s is not the safe durable-id projection", payload)
	}
	for _, forbidden := range []string{"url", "signingKey", "ciphertext", "capturedOutput", "output"} {
		if _, ok := decoded[forbidden]; ok {
			t.Fatalf("payload leaked %q: %s", forbidden, payload)
		}
	}
}

func TestPublishInTxUsesCallerTransaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink, subscription, record := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, subscription, sink, owner); err != nil {
		t.Fatal(err)
	}
	service := &Service{pool: pool}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.PublishInTx(ctx, tx, OperationFailed, record.String()); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("PublishInTx: %v", err)
	}
	var deliveries, drops, rateWindows, outboxIntents int
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM notification_deliveries),
		(SELECT count(*) FROM notification_delivery_rate_drops),
		(SELECT count(*) FROM notification_delivery_rate_windows),
		(SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested')`).Scan(&deliveries, &drops, &rateWindows, &outboxIntents); err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if deliveries != 0 || drops != 0 || rateWindows != 0 || outboxIntents != 0 {
		_ = tx.Rollback(ctx)
		t.Fatalf("PublishInTx committed delivery state before caller commit: deliveries=%d drops=%d rate_windows=%d outbox=%d", deliveries, drops, rateWindows, outboxIntents)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatalf("rollback caller transaction: %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM notification_deliveries),
		(SELECT count(*) FROM notification_delivery_rate_drops),
		(SELECT count(*) FROM notification_delivery_rate_windows),
		(SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested')`).Scan(&deliveries, &drops, &rateWindows, &outboxIntents); err != nil {
		t.Fatal(err)
	}
	if deliveries != 0 || drops != 0 || rateWindows != 0 || outboxIntents != 0 {
		t.Fatalf("rolled back PublishInTx left state: deliveries=%d drops=%d rate_windows=%d outbox=%d", deliveries, drops, rateWindows, outboxIntents)
	}
}

func TestNotificationOutboxRetriesThenDeadLettersWithVisibleFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink, subscription, record := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, subscription, sink, owner); err != nil {
		t.Fatal(err)
	}
	service := &Service{pool: pool}
	if err := service.Publish(ctx, OperationFailed, record.String()); err != nil {
		t.Fatal(err)
	}
	drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Second, PollInterval: time.Millisecond}, failingNotificationDispatcher{pool: pool}, notificationTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	limits, err := outbox.NotificationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	var previousDelay time.Duration
	for attempt := 1; attempt <= limits.MaximumAttempts; attempt++ {
		processed, err := drainer.ProcessOne(ctx)
		if err != nil || !processed {
			t.Fatalf("attempt %d processed=%t error=%v", attempt, processed, err)
		}
		if attempt < limits.MaximumAttempts {
			var available time.Time
			if err := pool.QueryRow(ctx, `SELECT available_at FROM outbox_events`).Scan(&available); err != nil {
				t.Fatal(err)
			}
			if !available.After(time.Now().UTC()) {
				t.Fatalf("retry is immediately reclaimable: available_at=%s", available)
			}
			var delay time.Duration
			if err := pool.QueryRow(ctx, `SELECT available_at-clock_timestamp() FROM outbox_events`).Scan(&delay); err != nil {
				t.Fatal(err)
			}
			if attempt > 1 && delay <= previousDelay-2*time.Second {
				t.Fatalf("retry delay did not increase: attempt %d delay=%v previous=%v", attempt, delay, previousDelay)
			}
			previousDelay = delay
			processed, err := drainer.ProcessOne(ctx)
			if err != nil || processed {
				t.Fatalf("backoff reclaimed notification: processed=%t error=%v", processed, err)
			}
			if _, err := pool.Exec(ctx, `UPDATE outbox_events SET available_at=clock_timestamp()-interval '1 second',lease_until=NULL`); err != nil {
				t.Fatal(err)
			}
		}
	}
	var attempts int
	var dead, failed time.Time
	var linked uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT outbox.attempts,outbox.dead_lettered_at,delivery.failed_at,delivery.outbox_event_id FROM notification_deliveries delivery JOIN outbox_events outbox ON outbox.id=delivery.outbox_event_id WHERE delivery.subscription_id=$1 AND delivery.event_record_id=$2`, subscription, record).Scan(&attempts, &dead, &failed, &linked); err != nil {
		t.Fatal(err)
	}
	if attempts != limits.MaximumAttempts || dead.IsZero() || failed.IsZero() || linked == uuid.Nil {
		t.Fatalf("attempts=%d dead=%s failed=%s outbox=%s", attempts, dead, failed, linked)
	}
}

func TestDrainerDeadLettersNotificationAfterRepeatedLeaseLoss(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	pool := harness.ApplicationPool()
	owner := seedNotificationOwner(ctx, t, harness)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := service.CreateSink(ctx, owner, SinkInput{Kind: "email", Recipient: "recipient@example.test"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.Subscribe(ctx, owner, SubscriptionInput{SinkID: sink.ID, EventType: OperationFailed})
	if err != nil {
		t.Fatal(err)
	}
	if err := service.Publish(ctx, OperationFailed, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE outbox_events SET attempts=$1 WHERE topic='notification.delivery-requested'`, outboxAttemptBound(t)); err != nil {
		t.Fatal(err)
	}
	dispatcher := &countingNotificationDispatcher{}
	drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, dispatcher, notificationTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	processed, err := drainer.ProcessOne(ctx)
	if err != nil || !processed {
		t.Fatalf("ProcessOne() = %t, %v", processed, err)
	}
	var attempts int
	var dead bool
	if err := pool.QueryRow(ctx, `SELECT attempts, dead_lettered_at IS NOT NULL FROM outbox_events WHERE topic='notification.delivery-requested'`).Scan(&attempts, &dead); err != nil {
		t.Fatal(err)
	}
	if dispatcher.calls != 0 || attempts != outboxAttemptBound(t)+1 || !dead {
		t.Fatalf("dispatches=%d attempts=%d dead=%t", dispatcher.calls, attempts, dead)
	}
}

func outboxAttemptBound(t *testing.T) int {
	t.Helper()
	limits, err := outbox.NotificationLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits.MaximumAttempts
}

type countingNotificationDispatcher struct{ calls int }

func (d *countingNotificationDispatcher) Dispatch(context.Context, outbox.Delivery) error {
	d.calls++
	return nil
}

func TestFleetRateLimitDropsAcrossSubscriptionsAndRecordsReceipt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink, subscription := uuid.New(), uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, subscription, sink, owner); err != nil {
		t.Fatal(err)
	}
	var dropped int
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		window := now.UTC().Truncate(time.Minute)
		if _, err = tx.Exec(ctx, `INSERT INTO notification_delivery_rate_windows(window_started_at,delivered_count) VALUES($1,$2)`, window, fleetDeliveryLimitPerMinute); err != nil {
			return err
		}
		admitted, err := admitFleetDeliveries(ctx, tx, now, []deliveryIntent{{event: OperationFailed, subscription: subscription, record: uuid.New()}})
		if err != nil {
			return err
		}
		if len(admitted) != 0 {
			t.Fatal("admitted a delivery after fleet-wide bound")
		}
		return tx.QueryRow(ctx, `SELECT count(*) FROM notification_delivery_rate_drops WHERE window_started_at=$1`, window).Scan(&dropped)
	})
	if err != nil {
		t.Fatal(err)
	}
	if dropped != 1 {
		t.Fatalf("drop receipts=%d, want 1", dropped)
	}
}

type failingNotificationDispatcher struct{ pool *pgxpool.Pool }

func (dispatcher failingNotificationDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	_, _ = dispatcher.pool.Exec(ctx, `UPDATE notification_deliveries SET failed_at=clock_timestamp() WHERE subscription_id=$1 AND event_record_id=$2`, delivery.NotificationSubscriptionID, delivery.NotificationEventRecordID)
	return ErrUnavailable
}

type notificationTelemetry struct{}

func (notificationTelemetry) RecordOutboxDelivery(context.Context, outbox.DeliveryTelemetry) {}

func applyNotificationSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql"} {
		data, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- names are fixed test-schema literals above.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	if err := appschema.Apply(ctx, harness.MigrationPool(), source); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"000000000111_notification_catalogue.sql", "000000000112_notification_sinks.sql", "000000000119_notification_delivery_producers.sql", "000000000120_notification_rate_limits.sql", "000000000126_notification_configuration.sql", "000000000150_audit_event_vocabulary.sql", "000000000152_notification_management.sql", "000000001170_notification_teams_automation.sql", "000000001620_notification_outbox.sql"} {
		data, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- names are fixed test-schema literals above.
		if err != nil {
			t.Fatal(err)
		}
		if _, err = harness.MigrationPool().Exec(ctx, string(data)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	if _, err = harness.MigrationPool().Exec(ctx, `ALTER TABLE notification_subscriptions ADD COLUMN IF NOT EXISTS group_scoped boolean NOT NULL DEFAULT false;
		CREATE TABLE IF NOT EXISTS notification_subscription_groups (subscription_id uuid NOT NULL REFERENCES notification_subscriptions (id) ON DELETE CASCADE, group_id uuid NOT NULL, PRIMARY KEY (subscription_id, group_id));
        GRANT SELECT, INSERT, DELETE ON notification_subscription_groups TO brewmdm_app;`); err != nil {
		t.Fatalf("apply group-scope schema additions: %v", err)
	}
}

type staticDEKProvider struct{ key []byte }

func (provider staticDEKProvider) WithDEK(_ context.Context, use func([]byte) error) error {
	return use(append([]byte(nil), provider.key...))
}

// A sealed webhook sink exercises the INSERT that carries every sealed column.
// Stage returned 503 for this exact request because the signing-key revision
// sentinel typed the uuid parameter as text (BMC-0084.01); the configured
// slack path in the test above never reaches that statement.
func TestCreateSealedWebhookSinkPersistsSealedMaterial(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	pool := harness.ApplicationPool()
	session := seedNotificationOwner(ctx, t, harness)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := service.CreateSink(ctx, session, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: "https://hooks.example.test/brewmdm", SigningKey: "sealed-webhook-signing-key"})
	if err != nil {
		t.Fatalf("CreateSink(webhook) error=%v", err)
	}
	if sink.Kind != "webhook" || sink.Host != "hooks.example.test" {
		t.Fatalf("CreateSink()=%+v", sink)
	}
	var signingKeyRevisions, ciphertextBytes int
	if err := pool.QueryRow(ctx, `SELECT count(signing_key_revision_id), coalesce(sum(octet_length(signing_key_ciphertext)),0) FROM notification_sinks WHERE id=$1`, sink.ID).Scan(&signingKeyRevisions, &ciphertextBytes); err != nil || signingKeyRevisions != 1 || ciphertextBytes == 0 {
		t.Fatalf("sealed signing key revisions=%d ciphertext bytes=%d error=%v", signingKeyRevisions, ciphertextBytes, err)
	}
	slackSink, err := service.CreateSink(ctx, session, SinkInput{Kind: "slack", DestinationSource: "sealed", URL: "https://hooks.example.test/slack"})
	if err != nil {
		t.Fatalf("CreateSink(sealed slack) error=%v", err)
	}
	sinks, err := service.ListSinks(ctx, session)
	if err != nil || len(sinks) != 2 {
		t.Fatalf("ListSinks()=%+v error=%v", sinks, err)
	}
	for _, id := range []string{sink.ID, slackSink.ID} {
		if err := service.DeleteSink(ctx, session, id); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSealedSinkMutationLogsBoundedTransactionFailure(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	session := seedNotificationOwner(ctx, t, harness)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool(), cipher)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo})))
	harness.ApplicationPool().Close()
	url, signingKey := "https://notification-transaction.example.test/hook", "notification-signing-key"
	if _, err := service.CreateSink(ctx, session, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: url, SigningKey: signingKey}); err == nil {
		t.Fatal("CreateSink() error = nil after transaction pool closure")
	}
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatalf("decode transaction log %q: %v", logs.String(), err)
	}
	if event["level"] != "ERROR" || event["event.kind"] != "store.transaction.failed" || event["error.type"] != "unavailable" || event["store.transaction.phase"] != "acquire" {
		t.Fatalf("transaction log = %#v", event)
	}
	for _, material := range []string{url, signingKey} {
		if strings.Contains(logs.String(), material) {
			t.Fatalf("transaction log exposed sealed material %q: %s", material, logs.String())
		}
	}
}

func TestUpdateSealedWebhookAndSlackSinksPersistsReplacementMaterial(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	pool := harness.ApplicationPool()
	session := seedNotificationOwner(ctx, t, harness)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}

	webhook, err := service.CreateSink(ctx, session, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: "https://hooks.example.test/original", SigningKey: "original-webhook-key"})
	if err != nil {
		t.Fatal(err)
	}
	const replacementWebhookURL = "https://hooks.example.test/replacement"
	const replacementWebhookKey = "replacement-webhook-key"
	if _, err := service.UpdateSink(ctx, session, webhook.ID, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: replacementWebhookURL, SigningKey: replacementWebhookKey}); err != nil {
		t.Fatalf("UpdateSink(webhook) error=%v", err)
	}
	assertSealedSinkMaterial(ctx, t, pool, cipher, webhook.ID, replacementWebhookURL, replacementWebhookKey)

	slack, err := service.CreateSink(ctx, session, SinkInput{Kind: "slack", DestinationSource: "sealed", URL: "https://hooks.example.test/slack-original"})
	if err != nil {
		t.Fatal(err)
	}
	const replacementSlackURL = "https://hooks.example.test/slack-replacement"
	if _, err := service.UpdateSink(ctx, session, slack.ID, SinkInput{Kind: "slack", DestinationSource: "sealed", URL: replacementSlackURL}); err != nil {
		t.Fatalf("UpdateSink(slack) error=%v", err)
	}
	assertSealedSinkMaterial(ctx, t, pool, cipher, slack.ID, replacementSlackURL, "")
}

// Setting or replacing a sealed webhook or Slack URL or a signing key is a
// secret write, so it is step-up (#1550): with an hour-old sign-in proof it is
// refused as step-up-required and the stored material is unchanged, while an
// edit that sets no sealed secret and a delete stay routine on the same
// session; inside the window the secret write succeeds.
func TestSealedSinkSecretWritesNeedAnInPlaceStepUp(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	pool := harness.ApplicationPool()
	session := seedNotificationOwner(ctx, t, harness)
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	const originalURL, originalKey = "https://hooks.example.test/original", "original-webhook-key"
	webhook, err := service.CreateSink(ctx, session, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: originalURL, SigningKey: originalKey})
	if err != nil {
		t.Fatal(err)
	}
	other, err := service.CreateSink(ctx, session, SinkInput{Kind: "slack", DestinationSource: "sealed", URL: "https://hooks.example.test/other"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, session.ID); err != nil {
		t.Fatal(err)
	}
	create := auth.WithStepUpSignal(ctx)
	if _, err := service.CreateSink(create, session, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: "https://hooks.example.test/new", SigningKey: "new-webhook-key"}); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(create) {
		t.Fatalf("stale sealed CreateSink error=%v marked=%t, want a marked refusal", err, auth.StepUpRequired(create))
	}
	replace := auth.WithStepUpSignal(ctx)
	if _, err := service.UpdateSink(replace, session, webhook.ID, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: "https://hooks.example.test/replacement", SigningKey: "replacement-webhook-key"}); !errors.Is(err, ErrForbidden) || !auth.StepUpRequired(replace) {
		t.Fatalf("stale sealed UpdateSink error=%v marked=%t, want a marked refusal", err, auth.StepUpRequired(replace))
	}
	assertSealedSinkMaterial(ctx, t, pool, cipher, webhook.ID, originalURL, originalKey)
	var sinks int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_sinks`).Scan(&sinks); err != nil || sinks != 2 {
		t.Fatalf("stale create left sinks=%d err=%v", sinks, err)
	}
	routine := auth.WithStepUpSignal(ctx)
	if _, err := service.UpdateSink(routine, session, other.ID, SinkInput{Kind: "email", DestinationSource: "sealed", Recipient: "alerts@example.test"}); err != nil || auth.StepUpRequired(routine) {
		t.Fatalf("stale edit that sets no sealed secret = %v marked=%t, want routine", err, auth.StepUpRequired(routine))
	}
	if err := service.DeleteSink(routine, session, other.ID); err != nil || auth.StepUpRequired(routine) {
		t.Fatalf("stale DeleteSink = %v marked=%t, want routine", err, auth.StepUpRequired(routine))
	}
	if _, err := pool.Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, session.ID); err != nil {
		t.Fatal(err)
	}
	const replacementURL, replacementKey = "https://hooks.example.test/replacement", "replacement-webhook-key"
	if _, err := service.UpdateSink(ctx, session, webhook.ID, SinkInput{Kind: "webhook", DestinationSource: "sealed", URL: replacementURL, SigningKey: replacementKey}); err != nil {
		t.Fatalf("in-window sealed UpdateSink = %v", err)
	}
	assertSealedSinkMaterial(ctx, t, pool, cipher, webhook.ID, replacementURL, replacementKey)
}

func assertSealedSinkMaterial(ctx context.Context, t *testing.T, pool *pgxpool.Pool, cipher endpointsecret.Cipher, sinkID, wantURL, wantKey string) {
	t.Helper()
	var urlRevision uuid.UUID
	var url endpointsecret.SealedValue
	var keyRevision *uuid.UUID
	var keyGeneration *int32
	var keyAADVersion *int16
	var keyNonce, keyCiphertext, keyTag []byte
	if err := pool.QueryRow(ctx, `SELECT endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,
		signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag
		FROM notification_sinks WHERE id=$1`, sinkID).Scan(&urlRevision, &url.DEKGeneration, &url.AADVersion, &url.Nonce, &url.Ciphertext, &url.Tag,
		&keyRevision, &keyGeneration, &keyAADVersion, &keyNonce, &keyCiphertext, &keyTag); err != nil {
		t.Fatal(err)
	}
	openedURL, err := cipher.Open(ctx, urlRevision.String(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(openedURL)
	if string(openedURL) != wantURL {
		t.Fatalf("opened URL = %q, want %q", openedURL, wantURL)
	}
	if wantKey == "" {
		if keyRevision != nil {
			t.Fatalf("slack sink retained a signing-key revision %s", keyRevision)
		}
		return
	}
	if keyRevision == nil {
		t.Fatal("webhook sink lost its signing-key revision")
	}
	if keyGeneration == nil || keyAADVersion == nil {
		t.Fatal("webhook sink lost signing-key custody metadata")
	}
	key := endpointsecret.SealedValue{DEKGeneration: uint32(*keyGeneration), AADVersion: uint16(*keyAADVersion), Nonce: keyNonce, Ciphertext: keyCiphertext, Tag: keyTag} // #nosec G115 -- positive schema-bounded custody versions are persisted by the service.
	openedKey, err := cipher.Open(ctx, keyRevision.String(), key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(openedKey)
	if string(openedKey) != wantKey {
		t.Fatalf("opened signing key = %q, want %q", openedKey, wantKey)
	}
}
