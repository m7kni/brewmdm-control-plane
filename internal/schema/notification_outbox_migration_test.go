package schema_test

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestNotificationOutboxMigrationMovesFanOutsToTheirTopic(t *testing.T) {
	current, err := cachedSchemaSource()
	if err != nil {
		t.Fatal(err)
	}
	index := slices.IndexFunc(current.Steps, func(step appschema.Step) bool {
		return bytes.Contains(step.SQL, []byte("-- Notification outbox conversion and retention."))
	})
	if index < 0 {
		t.Fatal("the notification outbox migration is missing")
	}
	ctx := t.Context()
	h := startEmptyParallel(t)
	prior := fingerprinttest.SnapshotSource(t, current, index)
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	fingerprinttest.Apply(ctx, t, h, target)
	fresh := fingerprinttest.CatalogFingerprint(ctx, t, h)
	h.Reset(t)
	fingerprinttest.Apply(ctx, t, h, prior)
	app := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := app.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	read := func(sql string, args ...any) string {
		t.Helper()
		var result string
		if err := app.QueryRow(ctx, sql, args...).Scan(&result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	var now time.Time
	if err := app.QueryRow(ctx, `SELECT statement_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	old := now.AddDate(-2, 0, 0)
	owner, sink, sub, delivery := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	pending, finished, dead, legacyNil := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	ordinary, audited, digest := uuid.New(), uuid.New(), uuid.New()
	pendingEvent, finishedEvent, deadEvent, auditEvent := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',$2)`, owner, old)
	exec(`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,$3)`, sink, owner, old)
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'group.member-joined',$3,$4)`, sub, sink, owner, old)
	exec(`INSERT INTO notification_audit_events(action,actor_user_id,sink_id,occurred_at) VALUES('sink-created',$1,$2,$3)`, owner, sink, old)
	exec(`INSERT INTO audit_events(id,event_type,occurred_at) VALUES($1,'foundation.started',$2)`, auditEvent, now)
	exec(`INSERT INTO notification_event_records(id,event_type,occurred_at) VALUES($1,'group.member-joined',$4),($2,'group.member-joined',$4),($3,'group.member-joined',$5)`, pendingEvent, finishedEvent, deadEvent, old, now)
	exec(`INSERT INTO notification_delivery_rate_windows(window_started_at,delivered_count) VALUES($1,1)`, old.Truncate(time.Minute))
	exec(`INSERT INTO notification_delivery_rate_drops(window_started_at,subscription_id,event_record_id,dropped_at) VALUES($1,$2,$3,$4)`, old.Truncate(time.Minute), sub, deadEvent, now)
	exec(`INSERT INTO notification_paused_drops(sink_id,event_record_id,dropped_at) VALUES($1,$2,$3)`, sink, pendingEvent, old)

	const reserved = "ffffffff-ffff-8fff-bfff-ffffffffffff"
	fanOuts := []struct {
		id, event              uuid.UUID
		created                time.Time
		lease, delivered, dead *time.Time
	}{{pending, pendingEvent, old, &now, nil, nil}, {finished, finishedEvent, old, nil, &old, nil}, {dead, deadEvent, now, nil, nil, &now}, {legacyNil, uuid.Nil, old, nil, nil, &old}}
	for _, row := range fanOuts {
		exec(`INSERT INTO outbox_events(id,topic,payload,created_at,available_at,lease_until,lease_generation,attempts,delivered_at,dead_lettered_at)
			VALUES($1,'notification.delivery-requested',jsonb_build_object('subscriptionId',$2::text,'eventRecordId',$3::text),$4,$4,$5,7,3,$6,$7)`,
			row.id, reserved, row.event.String(), row.created, row.lease, row.delivered, row.dead)
	}
	exec(`INSERT INTO outbox_events(id,topic,payload,created_at,available_at) VALUES
		($1,'notification.delivery-requested',jsonb_build_object('subscriptionId',$4::text,'eventRecordId',$5::text),$7,$7),
		($2,'audit.event-recorded',jsonb_build_object('auditEventId',$6::text),$7,$7),
		($3,'report.digest-ready',jsonb_build_object('reportDigestId',$3::uuid::text),$7,$7)`,
		ordinary, audited, digest, sub.String(), pendingEvent.String(), auditEvent.String(), now)
	exec(`UPDATE outbox_events SET delivered_at=$1 WHERE id=$2`, now, audited)
	exec(`INSERT INTO outbox_delivery_receipts(delivery_id,topic,audit_event_id,notified_at) VALUES($1,'audit.event-recorded',$2,$3)`, audited, auditEvent, now)
	exec(`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,outbox_event_id,created_at) VALUES($1,$2,$3,$4,$5)`, delivery, sub, pendingEvent, ordinary, old)

	const unchanged = `SELECT jsonb_build_array(
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM audit_events r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY delivery_id) FROM outbox_delivery_receipts r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM notification_audit_events r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM notification_sinks r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM notification_subscriptions r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM notification_deliveries r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM notification_event_records r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY window_started_at) FROM notification_delivery_rate_windows r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM notification_delivery_rate_drops r),
		(SELECT jsonb_agg(to_jsonb(r) ORDER BY sink_id,event_record_id) FROM notification_paused_drops r)
	)::text`
	const ordinaryRows = `SELECT jsonb_agg(to_jsonb(e)-'urgent' ORDER BY id)::text FROM outbox_events e WHERE id=ANY($1::uuid[])`
	const fanOutIdentity = `SELECT (to_jsonb(e)-ARRAY['urgent','topic','payload'])::text FROM outbox_events e WHERE id=$1`
	const fanOutPayload = `SELECT payload::text FROM outbox_events WHERE id=$1 AND topic='notification.fan-out-requested'`
	before, normal := read(unchanged), read(ordinaryRows, []uuid.UUID{ordinary, audited, digest})
	identities := make(map[uuid.UUID]string, len(fanOuts))
	for _, row := range fanOuts {
		identities[row.id] = read(fanOutIdentity, row.id)
	}

	// Reapplying the same target must not rewrite or recreate any row.
	for range 2 {
		fingerprinttest.Apply(ctx, t, h, target)
		assertMigrationState(ctx, t, h, target, index+1)
		if read(unchanged) != before || read(ordinaryRows, []uuid.UUID{ordinary, audited, digest}) != normal {
			t.Fatal("migration changed ordinary intents, retained audit identity, or notification history")
		}
		if got := read(`SELECT count(*)::text FROM outbox_events WHERE topic='notification.fan-out-requested'`); got != "4" {
			t.Fatalf("fan-outs after apply = %s, want 4", got)
		}
		if got := read(`SELECT count(*)::text FROM outbox_events WHERE urgent`); got != "0" {
			t.Fatalf("existing urgent intents = %s, want 0", got)
		}
		for _, row := range fanOuts {
			if got := read(fanOutPayload, row.id); got != `{"eventRecordId": "`+row.event.String()+`"}` {
				t.Fatalf("converted fan-out has wrong record payload: %s", got)
			}
			if read(fanOutIdentity, row.id) != identities[row.id] {
				t.Fatal("conversion changed fan-out identity, lease or pending state")
			}
		}
	}
	if got := fingerprinttest.CatalogFingerprint(ctx, t, h); !bytes.Equal(got, fresh) {
		t.Fatal("upgraded catalogue differs from a fresh schema")
	}

	const insert = `INSERT INTO outbox_events(topic,payload,created_at,available_at) VALUES($1,$2::jsonb,$3,$3)`
	valid := `{"eventRecordId":"` + pendingEvent.String() + `"}`
	exec(insert, "notification.fan-out-requested", valid, now)
	for _, rejected := range []struct{ topic, payload string }{
		{"notification.fan-out-requested", `{"eventRecordId":"` + pendingEvent.String() + `","subscriptionId":"` + sub.String() + `"}`},
		{"notification.fan-out-requested", `{"eventRecordId":null}`},
		{"notification.delivery-requested", valid},
		{"notification.delivery-requested", `{"eventRecordId":"` + pendingEvent.String() + `","subscriptionId":"` + reserved + `"}`},
		{"notification.other", valid},
	} {
		if _, err := app.Exec(ctx, insert, rejected.topic, rejected.payload, now); err == nil {
			t.Errorf("accepted %s %s", rejected.topic, rejected.payload)
		}
	}
}
