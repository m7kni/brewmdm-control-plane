package push

import (
	"context"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestPostgresOutcomeRecorderPersistsPushIncidentsAndRecoveryBoundaries(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startPushOutcomeSchema(t)
	pool := harness.ApplicationPool()
	enrolmentID := seedPushEnrolment(ctx, t, harness, "push-outcome-device", time.Now().UTC().Add(-time.Hour))
	recorder, err := NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}

	dead := Enrolment{ID: enrolmentID, Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "aa"}
	if err := recorder.Record(ctx, dead, OutcomeTokenDead); err != nil {
		t.Fatalf("record token-dead outcome: %v", err)
	}
	var enabled bool
	var topic, magic, token *string
	if err := pool.QueryRow(ctx, `SELECT enabled,topic,push_magic,token_hex FROM mdm_enrolments WHERE id=$1`, enrolmentID).Scan(&enabled, &topic, &magic, &token); err != nil {
		t.Fatal(err)
	}
	if enabled || topic != nil || magic != nil || token != nil {
		t.Fatalf("token-dead state enabled=%v topic=%v magic=%v token=%v", enabled, topic, magic, token)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", enrolmentID, 1)
	if err := recorder.Record(ctx, dead, OutcomeTokenDead); err != nil {
		t.Fatalf("replay token-dead outcome: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", enrolmentID, 1)

	if reported, err := recorder.ReportInactive(ctx, time.Microsecond); err != nil || reported != 1 {
		t.Fatalf("ReportInactive() = (%d, %v), want (1, nil)", reported, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.enrolment.inactive", enrolmentID, 1)
	if reported, err := recorder.ReportInactive(ctx, time.Microsecond); err != nil || reported != 0 {
		t.Fatalf("repeat ReportInactive() = (%d, %v), want (0, nil)", reported, err)
	}

	// TokenUpdate is the recovery boundary. It advances last_seen_at and lets a
	// later routing incident use the new topic without recreating the old alarm.
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET enabled=true,token_update_tally=1,topic='com.apple.mgmt.recovered',push_magic='magic',token_hex='bb',last_seen_at=clock_timestamp(),updated_at=clock_timestamp() WHERE id=$1`, enrolmentID); err != nil {
		t.Fatalf("restore token update: %v", err)
	}
	routing := Enrolment{ID: enrolmentID, Enabled: true, Topic: "com.apple.mgmt.recovered", PushMagic: "magic", TokenHex: "bb"}
	if err := recorder.Record(ctx, routing, OutcomeRoutingAlarm); err != nil {
		t.Fatalf("record routing outcome: %v", err)
	}
	if err := recorder.Record(ctx, routing, OutcomeRoutingAlarm); err != nil {
		t.Fatalf("replay routing outcome: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.routing-failure", enrolmentID, 1)
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET token_update_tally=2,token_hex='cc',last_seen_at=clock_timestamp(),updated_at=clock_timestamp() WHERE id=$1`, enrolmentID); err != nil {
		t.Fatalf("renew token update: %v", err)
	}
	routing.TokenHex = "cc"
	if err := recorder.Record(ctx, routing, OutcomeRoutingAlarm); err != nil {
		t.Fatalf("record routing failure after recovery: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.routing-failure", enrolmentID, 2)
	if err := recorder.Record(ctx, routing, OutcomeTokenDead); err != nil {
		t.Fatalf("record second token-dead outcome: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push.token-dead", enrolmentID, 2)
	if reported, err := recorder.ReportInactive(ctx, time.Microsecond); err != nil || reported != 1 {
		t.Fatalf("second ReportInactive() = (%d, %v), want (1, nil)", reported, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.enrolment.inactive", enrolmentID, 2)

	firstExpiry := time.Now().UTC().Add(20 * time.Minute).Truncate(time.Microsecond)
	seedPushCertificate(ctx, t, pool, firstExpiry)
	if err := recorder.Record(ctx, dead, OutcomeCertificateAlarm); err != nil {
		t.Fatalf("record certificate rejection: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.rejected", uuid.Nil, 1)
	if err := recorder.Record(ctx, dead, OutcomeCertificateAlarm); err != nil {
		t.Fatalf("replay certificate rejection: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.rejected", uuid.Nil, 1)
	if recorded, err := recorder.ReportCertificateExpiring(ctx); err != nil || !recorded {
		t.Fatalf("ReportCertificateExpiring() = (%v, %v), want (true, nil)", recorded, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.expiring", uuid.Nil, 1)
	if recorded, err := recorder.ReportCertificateExpiring(ctx); err != nil || recorded {
		t.Fatalf("repeat ReportCertificateExpiring() = (%v, %v), want (false, nil)", recorded, err)
	}
	secondExpiry := firstExpiry.Add(10 * time.Minute)
	seedPushCertificate(ctx, t, pool, secondExpiry)
	if recorded, err := recorder.ReportCertificateExpiring(ctx); err != nil || !recorded {
		t.Fatalf("replacement ReportCertificateExpiring() = (%v, %v), want (true, nil)", recorded, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.expiring", uuid.Nil, 2)
}

func TestPostgresOutcomeRecorderIgnoresCertificateRejectionWithoutCredential(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startPushOutcomeSchema(t)
	pool := harness.ApplicationPool()
	recorder, err := NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}

	if err := recorder.Record(ctx, Enrolment{ID: uuid.New()}, OutcomeCertificateAlarm); err != nil {
		t.Fatalf("record certificate rejection without a credential: %v", err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.push-certificate.rejected", uuid.Nil, 0)
}

func assertPushAuditAndWakeup(ctx context.Context, t *testing.T, pool *pgxpool.Pool, eventType string, subject uuid.UUID, want int) {
	t.Helper()
	var count int
	if subject == uuid.Nil {
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id IS NULL`, eventType).Scan(&count); err != nil {
			t.Fatal(err)
		}
	} else if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type=$1 AND subject_id=$2`, eventType, subject).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != want {
		t.Fatalf("%s audit count=%d, want %d", eventType, count, want)
	}
	var wakeups int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events event JOIN audit_events audit ON event.payload->>'auditEventId'=audit.id::text WHERE event.topic='audit.event-recorded' AND audit.event_type=$1`, eventType).Scan(&wakeups); err != nil {
		t.Fatal(err)
	}
	if wakeups != want {
		t.Fatalf("%s audit wakeups=%d, want %d", eventType, wakeups, want)
	}
}

func seedPushEnrolment(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID string, lastSeenAt time.Time) uuid.UUID {
	t.Helper()
	id := uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES($1)`, deviceID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,last_seen_at) VALUES($1,$2,$2,'device','com.apple.mgmt.instance','magic','aa',true,1,$3)`, id, deviceID, lastSeenAt); err != nil {
		t.Fatal(err)
	}
	return id
}

func seedPushCertificate(ctx context.Context, t *testing.T, pool *pgxpool.Pool, expiresAt time.Time) {
	t.Helper()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint,updated_at) VALUES('push-certificate','test/push-certificate','version/test','com.apple.mgmt.instance',$1,'test-account',clock_timestamp()) ON CONFLICT(credential_kind) DO UPDATE SET expires_at=EXCLUDED.expires_at,updated_at=EXCLUDED.updated_at`, expiresAt); err != nil {
		t.Fatal(err)
	}
}

func startPushOutcomeSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000180_mdm_enrolments.sql", "000000000182_mdm_credentials.sql", "000000000150_audit_event_vocabulary.sql", "000000001031_mdm_credential_expiry_alarms.sql"} {
		data, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatalf("read schema %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: data}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func TestPostgresInactiveAlarmContinuesPastFailedEnrolment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startPushOutcomeSchema(t)
	pool := h.ApplicationPool()
	recorder, err := NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	var second uuid.UUID
	for _, name := range []string{"first", "second"} {
		second = seedPushEnrolment(ctx, t, h, name, time.Now().UTC().Add(-time.Hour))
		if err := recorder.Record(ctx, Enrolment{ID: second, Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "magic", TokenHex: "aa"}, OutcomeTokenDead); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION fail_alarm() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN IF EXISTS (SELECT FROM mdm_enrolments WHERE device_channel_id='first' AND id=NEW.subject_id) THEN RAISE EXCEPTION 'injected failure'; END IF; RETURN NEW; END $$;
	CREATE TRIGGER fail_alarm BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.event_type='mdm.enrolment.inactive') EXECUTE FUNCTION fail_alarm()`); err != nil {
		t.Fatal(err)
	}
	if n, err := recorder.ReportInactive(ctx, time.Microsecond); n != 1 || err == nil {
		t.Fatalf("reported=%d err=%v, want one alarm and one failure", n, err)
	}
	assertPushAuditAndWakeup(ctx, t, pool, "mdm.enrolment.inactive", second, 1)
}
