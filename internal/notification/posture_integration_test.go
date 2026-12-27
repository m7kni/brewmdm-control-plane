package notification_test

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type postureRecordingEmailSender struct{ message email.Message }

func (sender *postureRecordingEmailSender) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	sender.message = message
	return email.Receipt{Queued: message.To}, nil
}

type postureRecipientDEK struct{}

func (postureRecipientDEK) WithDEK(_ context.Context, use func([]byte) error) error {
	return use(make([]byte, 32))
}

type postureFailedWakeup struct{}

func (postureFailedWakeup) Dispatch(context.Context, outbox.Delivery) error {
	return errors.New("burst wakeup fault")
}

// Exercise actual posture producers, retained audit/outbox, replay fanout and
// real HTML/text dispatch. Recipient authority is read at dispatch, not captured
// from the grant's Owner or a device's private metadata.
func TestPostureNotificationsProducerBridgeAndCurrentDestination(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	pool := h.ApplicationPool()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	owner, mac, command, queue, sink := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	exec(`WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner)
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,serial_number,authentication_generation) VALUES($1,'macOS','27.0','macos','Mac','PRIVATE-SERIAL-CANARY',gen_random_uuid())`, mac.String())
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,checked_out,topic,push_magic,token_hex,token_update_tally,last_seen_at) VALUES($1,$2,$2,'device',true,false,'PRIVATE-TOPIC-CANARY','PRIVATE-MAGIC-CANARY','aa',1,clock_timestamp())`, mac, mac.String())
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'SecurityInfo',$3,clock_timestamp()+interval '1 hour')`, command, command.String(), []byte("PRIVATE-PAYLOAD-CANARY"))
	// These facts model a reply acknowledged on the current enrolment queue.
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'acknowledged')`, queue, mac, command)
	exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,'Acknowledged',$4)`, queue, mac, command, []byte("fixture acknowledgement"))
	for path, value := range map[string]string{"SystemIntegrityProtectionEnabled": "true", "FDE_Enabled": "false", "FirewallSettings": `{"schemaVersion":1,"state":"reported","settings":{"FirewallEnabled":true}}`} {
		exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'SecurityInfo',$3,$4::jsonb,clock_timestamp())`, mac, command, "SecurityInfo/SecurityInfo/"+path, value)
	}
	// This Mac has no catalogue or delay reference and no agent. Set aside
	// OS currency and the Homebrew rules so the notifications rest on FileVault.
	for _, rule := range []string{"os-current", "agent-reporting", "homebrew-policy-conformance", "critical-vulnerabilities", "homebrew-current"} {
		exec(`INSERT INTO posture_rule_switches(policy_id,rule_id,switched_off,changed_by,changed_at) VALUES('macos',$1,true,$2,clock_timestamp())`, rule, owner)
	}
	cipher, err := endpointsecret.NewAESGCMCipher(postureRecipientDEK{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, sink, owner)
	setRecipient := func(address string) {
		t.Helper()
		revision := uuid.New()
		sealed, err := cipher.Seal(ctx, revision.String(), []byte(address))
		if err != nil {
			t.Fatal(err)
		}
		exec(`UPDATE notification_sinks SET destination_source='sealed', email_recipient_revision_id=$2, email_recipient_dek_generation=$3, email_recipient_aad_version=$4, email_recipient_nonce=$5, email_recipient_ciphertext=$6, email_recipient_tag=$7 WHERE id=$1`, sink, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag)
	}
	setRecipient("old-operator@example.test")
	subscriptions := map[notification.EventType]uuid.UUID{}
	for _, event := range []notification.EventType{notification.PostureDeviceRecovered, notification.PostureExceptionExpired} {
		id := uuid.New()
		subscriptions[event] = id
		exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, id, sink, string(event), owner)
	}
	limits, err := adminapi.PostureLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	producer, err := posture.NewService(pool, limits)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := producer.Sweep(ctx); err != nil || n != 0 {
		t.Fatalf("baseline=%d %v", n, err)
	}
	exec(`UPDATE mdm_inventory_facts SET value='true'::jsonb WHERE enrolment_id=$1 AND path='SecurityInfo/SecurityInfo/FDE_Enabled'`, mac)
	if n, err := producer.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("recovery=%d %v", n, err)
	}
	grant := uuid.New()
	var expiry time.Time
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()+interval '1 second'`).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO posture_exceptions(id,enrolment_id,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,'macos','firewall',$3,clock_timestamp(),$4)`, grant, mac, owner, expiry)
	if _, err := pool.Exec(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM ($1::timestamptz-clock_timestamp()))))`, expiry); err != nil {
		t.Fatal(err)
	}
	if n, err := producer.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("expiry=%d %v", n, err)
	}
	wakeup, err := outbox.NewPostgresAuditWakeupSink(pool)
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := notification.NewAuditBridgeDispatcher(pool, wakeup, notification.NewServiceForTest(pool))
	if err != nil {
		t.Fatal(err)
	}
	sender := &postureRecordingEmailSender{}
	dispatcher := notification.NewDispatcherForTest(pool, cipher, sender, email.Address{Address: "sender@example.test"}, "https://console.example.test")
	for _, event := range []notification.EventType{notification.PostureDeviceRecovered, notification.PostureExceptionExpired} {
		var delivery outbox.Delivery
		delivery.Topic = outbox.TopicAuditEventRecorded
		if err := pool.QueryRow(ctx, `SELECT o.id::text,o.payload->>'auditEventId' FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE o.topic='audit.event-recorded' AND a.event_type=$1`, string(event)).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
			t.Fatal(err)
		}
		failed, _ := notification.NewAuditBridgeDispatcher(pool, postureFailedWakeup{}, notification.NewServiceForTest(pool))
		if err := failed.Dispatch(ctx, delivery); err == nil {
			t.Fatal("bridge ignored wakeup fault")
		}
		exec(`CREATE FUNCTION fail_posture_notify() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.topic='notification.delivery-requested' THEN RAISE EXCEPTION 'posture fanout fault'; END IF; RETURN NEW; END $$`)
		exec(`CREATE TRIGGER fail_posture_notify BEFORE INSERT ON outbox_events FOR EACH ROW EXECUTE FUNCTION fail_posture_notify()`)
		if err := bridge.Dispatch(ctx, delivery); err == nil {
			t.Fatal("bridge committed fanout through fault")
		}
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1`, delivery.AuditEventID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("failed fanout leaked receipt: %d %v", n, err)
		}
		exec(`DROP TRIGGER fail_posture_notify ON outbox_events`)
		exec(`DROP FUNCTION fail_posture_notify()`)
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
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='notification.delivery-requested' AND payload->>'eventRecordId'=$1`, delivery.AuditEventID).Scan(&n); err != nil || n != 1 {
			t.Fatalf("fanout intents=%d %v", n, err)
		}
		// Destination changes after production/fanout must take effect at send.
		setRecipient("current-operator@example.test")
		var intent outbox.Delivery
		intent.Topic = outbox.TopicNotificationDeliveryRequested
		if err := pool.QueryRow(ctx, `SELECT id::text,payload->>'subscriptionId',payload->>'eventRecordId' FROM outbox_events WHERE topic='notification.delivery-requested' AND payload->>'eventRecordId'=$1`, delivery.AuditEventID).Scan(&intent.ID, &intent.NotificationSubscriptionID, &intent.NotificationEventRecordID); err != nil {
			t.Fatal(err)
		}
		if intent.NotificationSubscriptionID != subscriptions[event].String() {
			t.Fatal("fanout chose the wrong subscription")
		}
		if err := dispatcher.Dispatch(ctx, intent); err != nil {
			t.Fatal(err)
		}
		if len(sender.message.To) != 1 || sender.message.To[0] != "current-operator@example.test" {
			t.Fatal("stale or nonoperator destination")
		}
		for _, body := range []string{sender.message.HTML, sender.message.Text} {
			if !strings.Contains(body, mac.String()) || !strings.Contains(body, delivery.AuditEventID) {
				t.Fatal("actual subject/source identity missing")
			}
			for _, private := range []string{"PRIVATE-", "FDE_Enabled", "observedAt", "authentication_generation", owner.String(), "current-operator@example.test"} {
				if strings.Contains(body, private) {
					t.Fatalf("private source field escaped: %s", private)
				}
			}
			if event == notification.PostureExceptionExpired && (!strings.Contains(body, grant.String()) || !strings.Contains(strings.ToLower(body), "grant expired")) {
				t.Fatal("expiry did not describe the stored grant")
			}
		}
		// A mismatched source event can never be rendered under another event type.
		wrong := notification.PostureDeviceRecovered
		if event == wrong {
			wrong = notification.PostureExceptionExpired
		}
		if err := dispatcher.NotificationMessageDataErrorForTest(ctx, wrong, uuid.MustParse(delivery.AuditEventID)); err == nil {
			t.Fatal("renderer accepted wrong source event")
		}
	}
	// The group event is produced from the real pinned grant, then travels
	// through the same bridge/dispatcher without resolving its private name.
	group, cohort := uuid.New(), uuid.New()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'PRIVATE-GROUP-CANARY',1,$2,clock_timestamp(),clock_timestamp())`, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'PRIVATE-GROUP-CANARY',sha256('cohort'),$2,clock_timestamp())`} {
		if _, err := tx.Exec(ctx, q, group, owner); err != nil {
			_ = tx.Rollback(ctx)
			t.Fatal(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, mac)
	if err := pool.QueryRow(ctx, `SELECT clock_timestamp()+interval '1 second'`).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO posture_cohort_exceptions(id,group_id,group_revision,policy_id,rule_id,granted_by,granted_at,expires_at) VALUES($1,$2,1,'macos','firewall',$3,clock_timestamp(),$4)`, cohort, group, owner, expiry)
	if _, err := pool.Exec(ctx, `SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM ($1::timestamptz-clock_timestamp()))))`, expiry); err != nil {
		t.Fatal(err)
	}
	if n, err := producer.Sweep(ctx); err != nil || n != 1 {
		t.Fatalf("cohort expiry=%d %v", n, err)
	}
	var delivery outbox.Delivery
	delivery.Topic = outbox.TopicAuditEventRecorded
	if err := pool.QueryRow(ctx, `SELECT o.id::text,o.payload->>'auditEventId' FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE o.topic='audit.event-recorded' AND a.data->>'exceptionId'=$1`, cohort.String()).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
		t.Fatal(err)
	}
	if err := bridge.Dispatch(ctx, delivery); err != nil {
		t.Fatal(err)
	}
	var intent outbox.Delivery
	intent.Topic = outbox.TopicNotificationDeliveryRequested
	if err := pool.QueryRow(ctx, `SELECT id::text,payload->>'subscriptionId',payload->>'eventRecordId' FROM outbox_events WHERE topic='notification.delivery-requested' AND payload->>'eventRecordId'=$1`, delivery.AuditEventID).Scan(&intent.ID, &intent.NotificationSubscriptionID, &intent.NotificationEventRecordID); err != nil {
		t.Fatal(err)
	}
	if err := dispatcher.Dispatch(ctx, intent); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{sender.message.HTML, sender.message.Text} {
		if !strings.Contains(body, group.String()) || !strings.Contains(body, cohort.String()) || !strings.Contains(body, "Group revision") || strings.Contains(body, "PRIVATE-") || strings.Contains(body, owner.String()) {
			t.Fatal("cohort identity/privacy projection failed")
		}
	}
}
