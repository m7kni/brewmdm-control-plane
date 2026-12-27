package notification

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/email/emailtmpl"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

type burstFailedWakeup struct{}

func (burstFailedWakeup) Dispatch(context.Context, outbox.Delivery) error {
	return errors.New("burst wakeup fault")
}

func TestRevealBurstAuditBridgeFaultsReplayAndRenderer(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	actor, sink := uuid.New(), uuid.New()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, actor)
	exec(`INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, actor)
	exec(`INSERT INTO notification_sinks(id,kind,host,endpoint_url_revision_id,endpoint_url_dek_generation,endpoint_url_aad_version,endpoint_url_nonce,endpoint_url_ciphertext,endpoint_url_tag,signing_key_revision_id,signing_key_dek_generation,signing_key_aad_version,signing_key_nonce,signing_key_ciphertext,signing_key_tag,created_by_user_id,created_at) VALUES($1,'webhook','hooks.example.test',$2,1,1,decode('000000000000000000000000','hex'),decode('01','hex'),decode('00000000000000000000000000000000','hex'),$3,1,1,decode('000000000000000000000000','hex'),decode('02','hex'),decode('00000000000000000000000000000000','hex'),$4,clock_timestamp())`, sink, uuid.New(), uuid.New(), actor)
	exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'sensitive.reveal.burst',$3,clock_timestamp())`, uuid.New(), sink, actor)
	// Exercise the actual detector, not a hand-written alarm JSON fixture.
	for range int(accesscontrol.AccessControlV1SensitiveRevealBurstThreshold) {
		entry, err := audit.NewMDMActivationLockBypassRevealed(actor, uuid.New(), uuid.New(), uuid.NullUUID{}, true, "device_recovery", audit.MDMSecretRevealStepUpPerRevealAssertion, time.Now().UTC())
		if err != nil {
			t.Fatal(err)
		}
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error { return audit.NewPostgresAppender().Append(ctx, tx, entry) }); err != nil {
			t.Fatal(err)
		}
	}
	var delivery outbox.Delivery
	delivery.Topic = outbox.TopicAuditEventRecorded
	if err := pool.QueryRow(ctx, `SELECT o.id::text,o.payload->>'auditEventId' FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE a.event_type='sensitive.reveal.burst'`).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
		t.Fatal(err)
	}
	var auditBefore int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&auditBefore); err != nil {
		t.Fatal(err)
	}
	failed, err := NewAuditBridgeDispatcher(pool, burstFailedWakeup{}, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	if err := failed.Dispatch(ctx, delivery); err == nil || !strings.Contains(err.Error(), "burst wakeup fault") {
		t.Fatalf("wrong wakeup fault: %v", err)
	}
	if got := notificationIntentCount(ctx, t, pool); got != 0 {
		t.Fatal("failed wakeup published")
	}
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := NewAuditBridgeDispatcher(pool, wakeup, &Service{pool: pool})
	if err != nil {
		t.Fatal(err)
	}
	exec(`CREATE FUNCTION fail_burst_notify() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.topic='notification.delivery-requested' THEN RAISE EXCEPTION 'burst notify fault'; END IF; RETURN NEW; END $$`)
	exec(`CREATE TRIGGER fail_burst_notify BEFORE INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION fail_burst_notify()`)
	if err := bridge.Dispatch(ctx, delivery); err == nil || !strings.Contains(err.Error(), "burst notify fault") {
		t.Fatalf("wrong notification fault: %v", err)
	}
	if got := notificationIntentCount(ctx, t, pool); got != 0 {
		t.Fatal("failed notification intent committed")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("delivery receipt escaped rollback: %d %v", n, err)
	}
	exec(`DROP TRIGGER fail_burst_notify ON outbox_events`)
	// Concurrent retry deliveries use the alarm UUID as their one stable identity.
	var wg sync.WaitGroup
	errs := make(chan error, 3)
	for range 3 {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- bridge.Dispatch(ctx, delivery) }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := notificationIntentCount(ctx, t, pool); got != 1 {
		t.Fatalf("alarm fanout intents=%d want=1", got)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events`).Scan(&n); err != nil || n != auditBefore {
		t.Fatal("bridge recursed into audit producer")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries d JOIN notification_subscriptions s ON s.id=d.subscription_id WHERE d.event_record_id::text=$1 AND s.event_type='sensitive.reveal.burst'`, delivery.AuditEventID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("alarm UUID delivery identity missing: %d %v", n, err)
	}
	dispatcher := &Dispatcher{pool: pool, publicOrigin: "https://control.example.test"}
	presentation, data, err := dispatcher.notificationMessageData(ctx, SensitiveRevealBurst, uuid.MustParse(delivery.AuditEventID))
	if err != nil {
		t.Fatal(err)
	}
	var at time.Time
	if err := pool.QueryRow(ctx, `SELECT occurred_at FROM audit_events WHERE id=$1`, delivery.AuditEventID).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if presentation.Template != "sensitive-reveal-burst" || data.Link != "https://control.example.test/activity/audit-export" || len(data.Facts) != 2 || data.Facts[0] != (emailtmpl.Fact{Label: "Occurred", Value: emailtmpl.FormatAbsolute(at)}) || data.Facts[1] != (emailtmpl.Fact{Label: "Event record", Value: delivery.AuditEventID}) {
		t.Fatal("alarm notification admitted non-closed projection")
	}
	html, text, err := emailtmpl.Render(presentation.Template, data)
	if err != nil || html == "" || text == "" {
		t.Fatalf("alarm renderer failed: %v", err)
	}
	for _, body := range []string{html, text} {
		if !strings.Contains(strings.ToLower(body), "sensitive reveal burst") || !strings.Contains(body, delivery.AuditEventID) {
			t.Fatal("actual human alarm label/identity not rendered")
		}
		if strings.Contains(body, actor.String()) || strings.Contains(body, "escrow") || strings.Contains(body, "reasonCode") {
			t.Fatal("renderer exposed source reveal facts")
		}
	}
}
