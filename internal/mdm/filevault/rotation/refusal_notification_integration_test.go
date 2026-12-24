package rotation_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

type refusalMail struct{ messages []email.Message }

func (m *refusalMail) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	m.messages = append(m.messages, message)
	return email.Receipt{Delivered: message.To}, nil
}

// Device Error -> actual queue settlement -> audit outbox -> existing bridge ->
// Owner subscription -> email dispatcher. Only the network sender is replaced.
func TestRotationRefusalNotifiesOwnersOnceWithoutKeys(t *testing.T) {
	t.Parallel()
	const event notification.EventType = "mdm.filevault.rotation-failed"
	if !notification.KnownEvent(event) {
		t.Fatal("rotation refusal is not catalogued")
	}
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	owner, session := x.session("owner", 0)
	cipher, err := endpointsecret.NewCustodyCipher(x.manager)
	if err != nil {
		t.Fatal(err)
	}
	service, err := notification.NewService(x.h.ApplicationPool(), cipher)
	if err != nil {
		t.Fatal(err)
	}
	// Each subscribed Owner receives exactly one delivery through the same bridge.
	for _, actor := range []uuid.UUID{owner, func() uuid.UUID { u, _ := x.session("owner", 0); return u }()} {
		sink, revision := uuid.New(), uuid.New()
		sealed, err := cipher.Seal(x.ctx, revision.String(), []byte("owner@example.test"))
		if err != nil {
			t.Fatal(err)
		}
		x.exec(`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at) VALUES($1,'email',$2,$3,$4,$5,$6,$7,$8,clock_timestamp())`, sink, revision, sealed.DEKGeneration, sealed.AADVersion, sealed.Nonce, sealed.Ciphertext, sealed.Tag, actor)
		x.exec(`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,$3,$4,clock_timestamp())`, uuid.New(), sink, string(event), actor)
	}
	refused, err := x.request(owner, session, true)
	if err != nil {
		t.Fatal(err)
	}
	if x.deliver(x.queue).Command == nil {
		t.Fatal("rotation not delivered")
	}
	failure := map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain", "LocalizedDescription": oldPRK + " " + newPRK}}}
	x.answer(refused.CommandUUID.String(), "Error", failure)
	x.answer(refused.CommandUUID.String(), "Error", failure)
	if failures := x.failures(refused.RotationID); len(failures) != 1 || failures[0] != "command_failed" {
		t.Fatalf("failure facts=%v", failures)
	}
	verdict := x.verdict()
	if verdict.AnomalyOpen || !verdict.Recoverable || verdict.State != "escrowed_verified" {
		t.Fatal("refusal blocked recovery or opened an anomaly")
	}
	wakeup, err := outbox.NewPostgresAuditWakeupSink(x.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	bridge, err := notification.NewAuditBridgeDispatcher(x.h.ApplicationPool(), wakeup, service)
	if err != nil {
		t.Fatal(err)
	}
	var delivery outbox.Delivery
	delivery.Topic = outbox.TopicAuditEventRecorded
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT o.id::text,o.payload->>'auditEventId' FROM outbox_events o JOIN audit_events a ON a.id::text=o.payload->>'auditEventId' WHERE a.event_type=$1 AND a.data->>'rotationId'=$2`, string(event), refused.RotationID.String()).Scan(&delivery.ID, &delivery.AuditEventID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = bridge.Dispatch(x.ctx, delivery); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err = x.h.ApplicationPool().QueryRow(x.ctx, `SELECT count(*) FROM notification_deliveries WHERE event_record_id=$1`, delivery.AuditEventID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("Owner deliveries=%d want 2: %v", count, err)
	}
	rows, err := x.h.ApplicationPool().Query(x.ctx, `SELECT payload->>'subscriptionId',payload->>'eventRecordId' FROM outbox_events WHERE topic='notification.delivery-requested'`)
	if err != nil {
		t.Fatal(err)
	}
	var notifications []outbox.Delivery
	for rows.Next() {
		var d outbox.Delivery
		d.Topic = outbox.TopicNotificationDeliveryRequested
		if err = rows.Scan(&d.NotificationSubscriptionID, &d.NotificationEventRecordID); err != nil {
			t.Fatal(err)
		}
		notifications = append(notifications, d)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(notifications) != 2 {
		t.Fatalf("notification intents=%d want 2", len(notifications))
	}
	mail := &refusalMail{}
	dispatcher, err := notification.NewDispatcher(x.h.ApplicationPool(), cipher, notification.WebhookLimits{MaximumBodyBytes: 1024, Timeout: time.Second}, mail, email.Address{Address: "sender@example.test"}, "https://control.example.test")
	if err != nil {
		t.Fatal(err)
	}
	// The duplicated device result and bridge replay above must coalesce into
	// these two intents. Dispatch each intent once; transport-level replay is
	// not the rotation producer's duplicate-failure contract.
	for _, d := range notifications {
		if err = dispatcher.Dispatch(x.ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if len(mail.messages) != 2 {
		t.Fatalf("sent=%d want one per Owner", len(mail.messages))
	}
	for _, m := range mail.messages {
		for _, body := range []string{m.HTML, m.Text} {
			for _, key := range []string{oldPRK, newPRK} {
				if strings.Contains(body, key) {
					t.Fatal("recovery key escaped into rendered notification")
				}
			}
			if !strings.Contains(body, x.device) || !strings.Contains(body, "command_failed") {
				t.Fatal("notification did not name the device and closed failure class")
			}
			if strings.Contains(body, "LocalizedDescription") || strings.Contains(body, "ErrorChain") {
				t.Fatal("raw device errors escaped into notification")
			}
		}
	}
	// A failed command does not acquire the escrow-anomaly authority or prevent
	// the same fresh Owner from trying again.
	if _, err = x.request(owner, session, true); err != nil {
		t.Fatalf("later rotation blocked: %v", err)
	}
}
