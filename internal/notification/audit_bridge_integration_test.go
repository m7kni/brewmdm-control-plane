package notification

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAuditBridgePublishesOnlyFailedTerminalAuditAndCoalescesReplay(t *testing.T) {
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
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	failed := seedTerminalAuditDelivery(ctx, t, pool, "failed")
	if err := bridge.Dispatch(ctx, failed); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Dispatch(ctx, failed); err != nil {
		t.Fatal(err)
	}
	if got := notificationIntentCount(ctx, t, pool); got != 1 {
		t.Fatalf("failed audit replay produced %d notification intents, want 1", got)
	}
	succeeded := seedTerminalAuditDelivery(ctx, t, pool, "succeeded")
	if err := bridge.Dispatch(ctx, succeeded); err != nil {
		t.Fatal(err)
	}
	if got := notificationIntentCount(ctx, t, pool); got != 1 {
		t.Fatalf("non-failed terminal audit produced notification intent: %d", got)
	}
	unrelated := seedAuditDelivery(ctx, t, pool, "foundation.started", `{}`)
	if err := bridge.Dispatch(ctx, unrelated); err != nil {
		t.Fatal(err)
	}
	if got := notificationIntentCount(ctx, t, pool); got != 1 {
		t.Fatalf("unrelated audit produced notification intent: %d", got)
	}
}

func TestAuditBridgePublishesProductDomainFactsBeyondFailedOperations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), owner); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"endpoint.enrolled", "endpoint.retired", "endpoint.authentication-anomaly", "operation.dead-lettered"} {
		if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sink, kind, owner); err != nil {
			t.Fatal(err)
		}
	}
	wakeup, _ := outbox.NewPostgresAuditWakeupSink(pool)
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	for _, auditType := range []string{"device.enrollment.completed", "device.retirement.completed", "device.authentication.anomaly", "operation.target.dead-lettered"} {
		if err := bridge.Dispatch(ctx, seedAuditDelivery(ctx, t, pool, auditType, `{}`)); err != nil {
			t.Fatal(err)
		}
	}
	if got := notificationIntentCount(ctx, t, pool); got != 4 {
		t.Fatalf("product-domain intents=%d, want 4", got)
	}
}

func TestAuditBridgePublishesMDMPushEventsThroughTheExistingNotificationSink(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), owner); err != nil {
		t.Fatal(err)
	}
	for _, eventType := range []string{"mdm.push.token-dead", "mdm.enrolment.inactive", "mdm.push.routing-failure", "mdm.credential.expiring"} {
		if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sink, eventType, owner); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	enrolment := uuid.New()
	entries := []audit.Entry{}
	for _, build := range []func() (audit.Entry, error){
		func() (audit.Entry, error) { return audit.NewMDMPushTokenDead(audit.Server(), enrolment.String(), now) },
		func() (audit.Entry, error) {
			return audit.NewMDMEnrolmentInactive(audit.Server(), enrolment.String(), now, now.Add(time.Second))
		},
		func() (audit.Entry, error) {
			return audit.NewMDMPushRoutingFailure(audit.Server(), enrolment.String(), "com.apple.mgmt.instance", 1, now)
		},
		func() (audit.Entry, error) {
			return audit.NewMDMPushCertificateExpiring(audit.Server(), now.Add(time.Hour), now)
		},
	} {
		entry, err := build()
		if err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		for _, entry := range entries {
			if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, `SELECT id::text,payload->>'auditEventId' FROM outbox_events WHERE topic='audit.event-recorded' ORDER BY created_at,id`)
	if err != nil {
		t.Fatal(err)
	}
	var deliveries []outbox.Delivery
	for rows.Next() {
		var delivery outbox.Delivery
		if err := rows.Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		delivery.Topic = outbox.TopicAuditEventRecorded
		deliveries = append(deliveries, delivery)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	if len(deliveries) != 4 {
		t.Fatalf("MDM audit wakeups=%d, want 4", len(deliveries))
	}
	for _, delivery := range deliveries {
		if err := bridge.Dispatch(ctx, delivery); err != nil {
			t.Fatal(err)
		}
		if err := bridge.Dispatch(ctx, delivery); err != nil {
			t.Fatal(err)
		}
	}
	if got := notificationIntentCount(ctx, t, pool); got != 4 {
		t.Fatalf("MDM notification intents=%d, want 4", got)
	}
}

func seedTerminalAuditDelivery(ctx context.Context, t *testing.T, pool *pgxpool.Pool, state string) outbox.Delivery {
	return seedAuditDelivery(ctx, t, pool, "operation.target.terminal", `{"operationId":"`+uuid.NewString()+`","targetState":"`+state+`","terminalDisposition":"failed"}`)
}
func seedAuditDelivery(ctx context.Context, t *testing.T, pool *pgxpool.Pool, eventType, data string) outbox.Delivery {
	t.Helper()
	auditID, deliveryID := uuid.New(), uuid.New()
	if eventType == "operation.target.dead-lettered" {
		data = `{"operationId":"` + uuid.NewString() + `","deliveryAttemptId":"` + uuid.NewString() + `","terminalDisposition":"attempts-exhausted"}`
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, auditID, eventType, uuid.New(), data); err != nil {
			t.Fatal(err)
		}
	} else if eventType == "operation.target.terminal" {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, auditID, eventType, uuid.New(), data); err != nil {
			t.Fatal(err)
		}
	} else if eventType == "device.authentication.anomaly" {
		deviceID, keyID, challengeID := uuid.NewString(), uuid.NewString(), uuid.NewString()
		data = `{"schemaVersion":1,"anomalyClass":"session-proof-verification-failed","ceremony":"device-session","expected":"proof-valid","observed":"proof-invalid","disposition":"refused","deviceId":"` + deviceID + `","keyId":"` + keyID + `","challengeId":"` + challengeID + `","operationId":null}`
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, auditID, eventType, deviceID, data); err != nil {
			t.Fatal(err)
		}
	} else if eventType == "device.enrollment.completed" {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),$4::jsonb)`, auditID, eventType, uuid.New(), data); err != nil {
			t.Fatal(err)
		}
	} else if eventType == "device.retirement.completed" {
		if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,actor_user_id,occurred_at,data) VALUES($1,$2,$3,clock_timestamp(),'{"retiredCount":1}'::jsonb)`, auditID, eventType, uuid.New()); err != nil {
			t.Fatal(err)
		}
	} else if _, err := pool.Exec(ctx, `INSERT INTO audit_events(id,event_type,occurred_at,data) VALUES($1,$2,clock_timestamp(),$3::jsonb)`, auditID, eventType, data); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO outbox_events(id,topic,payload,created_at,available_at) VALUES($1,'audit.event-recorded',jsonb_build_object('auditEventId',$2::text),clock_timestamp(),clock_timestamp())`, deliveryID, auditID); err != nil {
		t.Fatal(err)
	}
	return outbox.Delivery{ID: deliveryID.String(), Topic: outbox.TopicAuditEventRecorded, AuditEventID: auditID.String()}
}
func notificationIntentCount(ctx context.Context, t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}
