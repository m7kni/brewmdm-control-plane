package notification

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

// Regression: catches a detector that uses a timer without selecting a stale
// authoritative endpoint row, or one that reports healthy endpoints.
func TestLivenessDetectorAuditsAndPublishesOnlyStaleEndpoints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := testdb.StartEmpty(t)
	applyLivenessNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()

	staleID, healthyID := uuid.New(), uuid.New()
	for id, lastSeen := range map[uuid.UUID]string{staleID: "25 hours", healthyID: "1 hour"} {
		if _, err := pool.Exec(ctx, `WITH observed AS (SELECT clock_timestamp() - $3::interval AS at) INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,last_seen_at,first_authoritative_activity_at) SELECT $1,$2,'test','active',gen_random_uuid(),clock_timestamp(),at,at FROM observed`, id, id.String(), lastSeen); err != nil {
			t.Fatalf("seed endpoint %s: %v", id, err)
		}
	}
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
	if _, err := pool.Exec(ctx, `INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'endpoint.stopped-reporting',$3,clock_timestamp())`, uuid.New(), sink, owner); err != nil {
		t.Fatal(err)
	}

	detector, err := NewLivenessDetector(pool, audit.NewPostgresAppender(), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if reported, err := detector.Run(ctx); err != nil || reported != 1 {
		t.Fatalf("Run() = (%d, %v), want (1, nil)", reported, err)
	}
	if reported, err := detector.Run(ctx); err != nil || reported != 0 {
		t.Fatalf("second Run() = (%d, %v), want (0, nil)", reported, err)
	}
	var staleAuditCount, healthyAuditCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE subject_id=$1), count(*) FILTER (WHERE subject_id=$2) FROM audit_events WHERE event_type='device.stopped-reporting'`, staleID, healthyID).Scan(&staleAuditCount, &healthyAuditCount); err != nil {
		t.Fatal(err)
	}
	if staleAuditCount != 1 || healthyAuditCount != 0 {
		t.Fatalf("stopped-reporting audit rows = stale:%d healthy:%d, want stale:1 healthy:0", staleAuditCount, healthyAuditCount)
	}
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at=clock_timestamp() WHERE id=$1`, staleID); err != nil {
		t.Fatal(err)
	}
	if reported, err := detector.Run(ctx); err != nil || reported != 0 {
		t.Fatalf("recovery Run() = (%d, %v), want (0, nil)", reported, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at=clock_timestamp() - interval '25 hours' WHERE id=$1`, staleID); err != nil {
		t.Fatal(err)
	}
	if reported, err := detector.Run(ctx); err != nil || reported != 1 {
		t.Fatalf("post-recovery Run() = (%d, %v), want (1, nil)", reported, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='device.stopped-reporting' AND subject_id=$1`, staleID).Scan(&staleAuditCount); err != nil {
		t.Fatal(err)
	}
	if staleAuditCount != 2 {
		t.Fatalf("post-recovery stopped-reporting audits=%d, want 2", staleAuditCount)
	}

	var delivery outbox.Delivery
	if err := pool.QueryRow(ctx, `SELECT id::text, payload->>'auditEventId' FROM outbox_events WHERE topic='audit.event-recorded' ORDER BY created_at DESC LIMIT 1`).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
		t.Fatal(err)
	}
	delivery.Topic = outbox.TopicAuditEventRecorded
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	if err := bridge.Dispatch(ctx, delivery); err != nil {
		t.Fatal(err)
	}
	if got := notificationIntentCount(ctx, t, pool); got != 1 {
		t.Fatalf("stale endpoint notification intents=%d, want 1", got)
	}
}

func TestLivenessDetectorTransactionFailureAttribution(t *testing.T) {
	harness := testdb.StartEmpty(t)
	applyLivenessNotificationSchema(context.Background(), t, harness)
	cfg := harness.ApplicationPool().Config()
	// Hide application tables only on the fault pool. PostgreSQL begins and
	// rolls back a real transaction, and the fixture schema stays intact.
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	const threshold = 37*time.Hour + 19*time.Minute + 43*time.Second
	detector, err := NewLivenessDetector(pool, audit.NewPostgresAppender(), threshold)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		activeSpan bool
	}{{"active-span", true}, {"no-span", false}} {
		t.Run(tc.name, func(t *testing.T) {
			capture := obstest.NewCapture(t)
			ctx := obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
			var span trace.Span
			if tc.activeSpan {
				ctx, span = capture.Provider.Tracer("test").Start(ctx, "fixture-liveness-pass")
			}
			reported, err := detector.Run(ctx)
			if span != nil {
				span.End()
			}
			var pgErr *pgconn.PgError
			if reported != 0 || !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
				t.Fatalf("Run reported %d, error type %T; want zero and the injected undefined-table failure", reported, err)
			}
			assertLivenessFailureExport(ctx, t, capture, threshold)
		})
	}
}

func assertLivenessFailureExport(ctx context.Context, t *testing.T, capture *obstest.Capture, threshold time.Duration) {
	t.Helper()
	if len(capture.Logs) != 1 {
		t.Fatalf("exported logs = %d, want one transaction failure", len(capture.Logs))
	}
	record := capture.Logs[0]
	if record.Body().AsString() != "brewmdm.store.transaction.failed" {
		t.Fatal("expected the store transaction failure log")
	}
	want := map[string]string{
		"event.kind": "store.transaction.failed", "error.type": "unavailable", "error.stage": "transaction",
		"store.transaction.domain": "application", "store.transaction.phase": "operation",
		"store.transaction.operation": "notification.liveness.evaluate", "store.transaction.error.type": "unavailable",
	}
	fields := map[string]string{}
	record.WalkAttributes(func(kv attribute.KeyValue) bool {
		fields[string(kv.Key)] = kv.Value.AsString()
		return true
	})
	for key, value := range want {
		if fields[key] != value {
			t.Errorf("failure log missing expected %s = %q", key, value)
		}
	}
	if len(fields) != len(want) {
		t.Errorf("failure log field count = %d, want %d", len(fields), len(want))
	}
	if !record.TraceID().IsValid() || !record.SpanID().IsValid() {
		t.Error("failure log did not carry a trace and span")
	}
	if active := trace.SpanContextFromContext(ctx); active.IsValid() && (record.TraceID() != active.TraceID() || record.SpanID() != active.SpanID()) {
		t.Error("failure log did not retain the active trace and span")
	}
	for _, span := range capture.Traces.GetSpans() {
		if span.SpanContext.TraceID() != record.TraceID() || span.SpanContext.SpanID() != record.SpanID() {
			continue
		}
		if span.Status.Code != codes.Error || span.Status.Description != "unavailable" || len(span.Events) != 0 {
			t.Error("correlated span did not carry only the bounded failure status")
		}
		attrs := attribute.NewSet(span.Attributes...)
		delete(want, "event.kind")
		if attrs.Len() != len(want) {
			t.Errorf("failure span attribute count = %d, want %d", attrs.Len(), len(want))
		}
		for key, value := range want {
			if actual, _ := attrs.Value(attribute.Key(key)); actual.AsString() != value {
				t.Errorf("failure span missing expected %s = %q", key, value)
			}
		}
		obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte("managed_endpoints"), []byte("endpoint_stopped_reporting"), []byte(threshold.String()), []byte("42P01"))
		return
	}
	t.Error("correlated failure span was not exported")
}

func applyLivenessNotificationSchema(ctx context.Context, t *testing.T, harness *testdb.Harness) {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql"} {
		data, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed test-schema fragment names.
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
	for _, name := range []string{"000000000111_notification_catalogue.sql", "000000000112_notification_sinks.sql", "000000000119_notification_delivery_producers.sql", "000000000120_notification_rate_limits.sql", "000000000126_notification_configuration.sql", "000000000137_endpoint_stopped_reporting.sql", "000000000146_mirror_assignment.sql", "000000000152_notification_management.sql", "000000001170_notification_teams_automation.sql", "000000001620_notification_outbox.sql"} {
		data, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- fixed test-schema fragment names.
		if err != nil {
			t.Fatal(err)
		}
		if _, err := harness.MigrationPool().Exec(ctx, string(data)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	if _, err := harness.MigrationPool().Exec(ctx, `ALTER TABLE notification_subscriptions ADD COLUMN IF NOT EXISTS group_scoped boolean NOT NULL DEFAULT false;
		CREATE TABLE IF NOT EXISTS notification_subscription_groups (subscription_id uuid NOT NULL REFERENCES notification_subscriptions (id) ON DELETE CASCADE, group_id uuid NOT NULL, PRIMARY KEY (subscription_id, group_id));
        GRANT SELECT, INSERT, DELETE ON notification_subscription_groups TO brewmdm_app;`); err != nil {
		t.Fatalf("apply group-scope schema additions: %v", err)
	}
}
