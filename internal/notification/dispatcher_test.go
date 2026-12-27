package notification

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDispatcherBuildsSafeSlackAndWebhookPayloads(t *testing.T) {
	for _, kind := range []string{"slack", "webhook"} {
		t.Run(kind, func(t *testing.T) {
			// Payload construction is deliberately separate from egress: the
			// sender fake observes exactly what an authenticated sink receives.
			body, err := notificationPayload(kind, "operation.failed", "123e4567-e89b-42d3-a456-426614174000", "https://console.example.test")
			if err != nil {
				t.Fatal(err)
			}
			var value map[string]any
			if err := json.Unmarshal(body, &value); err != nil {
				t.Fatal(err)
			}
			if kind == "webhook" && (len(value) != 7 || value["schemaVersion"] != float64(2) || value["eventType"] != "operation.failed" || value["eventRecordId"] != "123e4567-e89b-42d3-a456-426614174000" || value["occurredAt"] == "" || value["subject"] != nil || !strings.Contains(value["consoleUrl"].(string), "recordId=123e4567-e89b-42d3-a456-426614174000")) {
				t.Fatalf("webhook payload=%s", body)
			}
			if kind == "slack" && (len(value) != 1 || value["text"] == "" || !strings.Contains(value["text"].(string), "https://console.example.test/settings/notifications?recordId=123e4567-e89b-42d3-a456-426614174000")) {
				t.Fatalf("slack payload=%s", body)
			}
			for _, forbidden := range []string{"signingKey", "ciphertext", "capturedOutput", "output"} {
				if _, ok := value[forbidden]; ok {
					t.Fatalf("payload leaked %q: %s", forbidden, body)
				}
			}
		})
	}
}

func TestSyntheticDeliveryLinksUseTestID(t *testing.T) {
	t.Parallel()
	ctx, f := newAutomationFixture(t)
	for _, input := range []SinkInput{
		{Kind: "webhook", URL: "https://hooks.example.test/x", SigningKey: "synthetic-signing-key"},
		{Kind: "slack", URL: "https://hooks.example.test/slack"},
		{Kind: "teams", URL: syntheticTeamsURL},
	} {
		t.Run(input.Kind, func(t *testing.T) {
			sink, err := f.service.CreateSink(ctx, f.session, input)
			if err != nil {
				t.Fatal(err)
			}
			sends := 0
			f.sender.afterSend = func() { sends++ }
			if err := f.dispatcher.TestSink(ctx, uuid.MustParse(sink.ID)); err != nil {
				t.Fatal(err)
			}
			if sends != 1 {
				t.Fatalf("test delivery sent %d times, want once", sends)
			}
			body := string(f.sender.body)
			_, tail, ok := strings.Cut(body, "https://console.example.test/settings/notifications?testId=")
			if !ok || strings.Contains(body, "?recordId=") {
				t.Fatal("synthetic delivery must link to testId, not recordId")
			}
			id, _, _ := strings.Cut(tail, `"`)
			if uuid.Validate(id) != nil || strings.Count(body, id) != 2 || !strings.Contains(body, "notification.test") {
				t.Fatal("test link does not match the synthetic payload identity")
			}
		})
	}
}

func TestTeamsPayloadIsAnAdaptiveCardEnvelopeWithConsoleLink(t *testing.T) {
	body, err := notificationPayload("teams", "operation.failed", "123e4567-e89b-42d3-a456-426614174000", "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	var value struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Schema  string `json:"$schema"`
				Type    string `json:"type"`
				Version string `json:"version"`
				Body    []struct {
					Type  string                          `json:"type"`
					Facts []struct{ Title, Value string } `json:"facts"`
				} `json:"body"`
				Actions []struct{ Type, Title, URL string } `json:"actions"`
			} `json:"content"`
		} `json:"attachments"`
	}
	if err := json.Unmarshal(body, &value); err != nil {
		t.Fatal(err)
	}
	if value.Type != "message" || len(value.Attachments) != 1 {
		t.Fatalf("teams envelope=%s", body)
	}
	card := value.Attachments[0]
	if card.ContentType != "application/vnd.microsoft.card.adaptive" || card.Content.Type != "AdaptiveCard" || card.Content.Schema == "" || card.Content.Version == "" {
		t.Fatalf("teams card=%s", body)
	}
	if len(card.Content.Actions) != 1 || card.Content.Actions[0].Type != "Action.OpenUrl" || card.Content.Actions[0].URL != "https://console.example.test/settings/notifications?recordId=123e4567-e89b-42d3-a456-426614174000" {
		t.Fatalf("teams link=%s", body)
	}
	if !strings.Contains(string(body), "operation.failed") {
		t.Fatalf("teams event missing: %s", body)
	}
	for _, forbidden := range []string{"signingKey", "ciphertext", "webhookUrl"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("teams payload leaked %q: %s", forbidden, body)
		}
	}
}

func TestNewDispatcherAllowsDisabledEmailWithoutBlockingStartup(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	dispatcher, err := NewDispatcher(
		harness.ApplicationPool(),
		passthroughCipher{},
		WebhookLimits{MaximumBodyBytes: 1024, Timeout: time.Second},
		unavailableEmailSender{},
		email.Address{},
		"https://console.example.test",
	)
	if err != nil || dispatcher == nil {
		t.Fatalf("NewDispatcher() dispatcher=%v err=%v", dispatcher, err)
	}
}

func TestDispatcherEmailUsesInjectedAdapterAndDoesNotExposeRecipient(t *testing.T) {
	t.Parallel()
	poolHarness := testdb.StartEmpty(t)
	ctx := context.Background()
	applyNotificationSchema(ctx, t, poolHarness)
	pool := poolHarness.ApplicationPool()
	owner, sink, subscription, record, endpointID, operationID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at) VALUES($1,'email',$2,1,1,decode('000000000000000000000000','hex'),decode('a1b2c3d4','hex'),decode('00000000000000000000000000000000','hex'),$3,clock_timestamp())`, []any{sink, uuid.New(), owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, []any{subscription, sink, owner}},
		{`INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, []any{record, endpointID, operationID}},
		{`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, []any{uuid.New(), subscription, record}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	fake := &recordingEmailSender{receipt: email.Receipt{Queued: []string{"recipient@example.test"}}}
	dispatcher := &Dispatcher{pool: pool, cipher: passthroughCipher{}, emailSender: fake, emailFrom: email.Address{Address: "sender@example.test"}, publicOrigin: "https://console.example.test"}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: record.String()}); err != nil {
		t.Fatal(err)
	}
	if fake.message.To[0] != "recipient@example.test" || !strings.Contains(fake.message.Text, record.String()) || !strings.Contains(fake.message.HTML, "https://console.example.test") {
		t.Fatalf("message=%+v", fake.message)
	}
	var ciphertext string
	if err := pool.QueryRow(ctx, `SELECT encode(email_recipient_ciphertext,'hex') FROM notification_sinks WHERE id=$1`, sink).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(ciphertext, "726563697069656e74406578616d706c652e74657374") {
		t.Fatal("recipient persisted plaintext")
	}
}

func TestDispatcherEmailFailureRecordsFailedAt(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	applyNotificationSchema(ctx, t, harness)
	pool := harness.ApplicationPool()
	owner, sink, subscription, record, endpointID, operationID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state,created_at) VALUES($1,'owner','active',clock_timestamp())`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,email_recipient_revision_id,email_recipient_dek_generation,email_recipient_aad_version,email_recipient_nonce,email_recipient_ciphertext,email_recipient_tag,created_by_user_id,created_at) VALUES($1,'email',$2,1,1,decode('000000000000000000000000','hex'),decode('a1b2c3d4','hex'),decode('00000000000000000000000000000000','hex'),$3,clock_timestamp())`, []any{sink, uuid.New(), owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, []any{subscription, sink, owner}},
		{`INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, []any{record, endpointID, operationID}},
		{`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, []any{uuid.New(), subscription, record}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	delivery := outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.String(), NotificationEventRecordID: record.String()}
	dispatcher := &Dispatcher{pool: pool, cipher: passthroughCipher{}, emailSender: unavailableEmailSender{}, emailFrom: email.Address{Address: "sender@example.test"}, publicOrigin: "https://console.example.test"}
	status := func() (*time.Time, *time.Time) {
		t.Helper()
		var failed, delivered *time.Time
		if err := pool.QueryRow(ctx, `SELECT failed_at, delivered_at FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, subscription, record).Scan(&failed, &delivered); err != nil {
			t.Fatal(err)
		}
		return failed, delivered
	}
	if err := dispatcher.Dispatch(ctx, delivery); !errors.Is(err, email.ErrUnavailable) {
		t.Fatalf("send error = %v", err)
	}
	failed, delivered := status()
	if failed == nil || delivered != nil {
		t.Fatalf("failed=%v delivered=%v", failed, delivered)
	}
	var latest *time.Time
	if err := pool.QueryRow(ctx, `SELECT MAX(d.failed_at) FROM notification_deliveries d JOIN notification_subscriptions s ON s.id=d.subscription_id WHERE s.sink_id=$1`, sink).Scan(&latest); err != nil || latest == nil || !latest.Equal(*failed) {
		t.Fatalf("sink failure = %v, err=%v", latest, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE notification_deliveries SET failed_at=NULL WHERE subscription_id=$1`, subscription); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := dispatcher.Dispatch(cancelled, delivery); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancelled error = %v", err)
	}
	failed, delivered = status()
	if failed == nil || delivered != nil {
		t.Fatalf("cancelled: failed=%v delivered=%v", failed, delivered)
	}
	dispatcher.emailSender = &recordingEmailSender{receipt: email.Receipt{Queued: []string{"recipient@example.test"}}}
	if err := dispatcher.Dispatch(ctx, delivery); err != nil {
		t.Fatal(err)
	}
	failed, delivered = status()
	if failed != nil || delivered == nil {
		t.Fatalf("success: failed=%v delivered=%v", failed, delivered)
	}
	dispatcher.emailSender = unavailableEmailSender{}
	if err := dispatcher.Dispatch(ctx, delivery); !errors.Is(err, email.ErrUnavailable) {
		t.Fatalf("late error = %v", err)
	}
	failed, delivered = status()
	if failed != nil || delivered == nil {
		t.Fatalf("late failure: failed=%v delivered=%v", failed, delivered)
	}
}

func TestDispatcherRequiresReentryOfLegacySinksAndKeepsDeliveryHistory(t *testing.T) {
	t.Parallel()
	poolHarness := testdb.StartWithSchema(t, fullSchemaSource(t))
	ctx := context.Background()
	pool := poolHarness.ApplicationPool()
	session := seedNotificationOwner(ctx, t, poolHarness)
	owner := uuid.MustParse(session.UserID)
	slackSink, emailSink, slackSubscription, emailSubscription, slackRecord, emailRecord, endpointID, operationID := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO notification_allowed_hosts(host,created_by_user_id,created_at) VALUES('hooks.example.test',$1,clock_timestamp())`, []any{owner}},
		{`INSERT INTO notification_sinks(id,kind,host,destination_source,created_by_user_id,created_at) VALUES($1,'slack','hooks.example.test','process-configuration',$2,clock_timestamp())`, []any{slackSink, owner}},
		{`INSERT INTO notification_sinks(id,kind,destination_source,created_by_user_id,created_at) VALUES($1,'email','process-configuration',$2,clock_timestamp())`, []any{emailSink, owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, []any{slackSubscription, slackSink, owner}},
		{`INSERT INTO notification_subscriptions(id,sink_id,event_type,created_by_user_id,created_at) VALUES($1,$2,'operation.failed',$3,clock_timestamp())`, []any{emailSubscription, emailSink, owner}},
		{`INSERT INTO audit_events(id,event_type,subject_id,occurred_at,data) VALUES($1,'operation.target.terminal',$2,clock_timestamp(),jsonb_build_object('operationId',$3::text,'targetState','failed','terminalDisposition','policy-changed'))`, []any{emailRecord, endpointID, operationID}},
		{`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, []any{uuid.New(), slackSubscription, slackRecord}},
		{`INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, []any{uuid.New(), emailSubscription, emailRecord}},
	} {
		if _, err := pool.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, cipher)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateSink(ctx, session, SinkInput{Kind: "email", DestinationSource: "process-configuration"}); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted a new file-backed sink")
	}
	webhook := &recordingWebhookSender{err: ErrUnavailable}
	mail := &recordingEmailSender{}
	dispatcher := &Dispatcher{pool: pool, cipher: cipher, sender: webhook, emailSender: mail, emailFrom: email.Address{Address: "sender@example.test"}, publicOrigin: "https://console.example.test"}
	for _, sink := range []uuid.UUID{slackSink, emailSink} {
		if err := dispatcher.TestSink(ctx, sink); !errors.Is(err, ErrUnavailable) {
			t.Fatal("test delivery did not report that a legacy destination is unavailable")
		}
	}
	slackDelivery := outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: slackSubscription.String(), NotificationEventRecordID: slackRecord.String()}
	if err := dispatcher.Dispatch(ctx, slackDelivery); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("slack error = %v", err)
	}
	var failed, delivered *time.Time
	if err := pool.QueryRow(ctx, `SELECT failed_at, delivered_at FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, slackSubscription, slackRecord).Scan(&failed, &delivered); err != nil || failed == nil || delivered != nil {
		t.Fatalf("slack failure: failed=%v delivered=%v err=%v", failed, delivered, err)
	}
	if _, err := service.UpdateSink(ctx, session, slackSink.String(), SinkInput{Kind: "slack", URL: "https://hooks.example.test/services/synthetic"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.UpdateSink(ctx, session, emailSink.String(), SinkInput{Kind: "email", Recipient: "configured@example.test"}); err != nil {
		t.Fatal(err)
	}
	webhook.err = nil
	if err := dispatcher.Dispatch(ctx, slackDelivery); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT failed_at, delivered_at FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, slackSubscription, slackRecord).Scan(&failed, &delivered); err != nil || failed != nil || delivered == nil {
		t.Fatalf("slack success: failed=%v delivered=%v err=%v", failed, delivered, err)
	}
	if webhook.hook.URL != "https://hooks.example.test/services/synthetic" || !strings.Contains(string(webhook.body), "https://console.example.test/settings/notifications?recordId="+slackRecord.String()) {
		t.Fatalf("configured slack dispatch = %#v %s", webhook.hook, webhook.body)
	}
	if err := service.SetSinkTester(dispatcher); err != nil {
		t.Fatal(err)
	}
	mail.receipt = email.Receipt{PermanentBounces: []string{"configured@example.test"}}
	t.Run("test send reports bounce", func(t *testing.T) {
		result, err := service.TestSink(ctx, session, emailSink.String())
		if err != nil || result.Outcome != "failed" {
			t.Fatalf("notification test outcome = %q, want failed after a permanent bounce: %v", result.Outcome, err)
		}
	})
	mail.receipt = email.Receipt{Queued: []string{"configured@example.test"}}
	if result, err := service.TestSink(ctx, session, emailSink.String()); err != nil || result.Outcome != "succeeded" {
		t.Fatalf("notification test outcome = %q, want succeeded after acceptance: %v", result.Outcome, err)
	}
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: emailSubscription.String(), NotificationEventRecordID: emailRecord.String()}); err != nil {
		t.Fatal(err)
	}
	if len(mail.message.To) != 1 || mail.message.To[0] != "configured@example.test" {
		t.Fatalf("configured email recipient = %#v", mail.message.To)
	}
	webhookSink, err := service.CreateSink(ctx, session, SinkInput{Kind: "webhook", URL: "https://hooks.example.test/webhook", SigningKey: "fixture-webhook-signing-key"})
	if err != nil {
		t.Fatal(err)
	}
	webhookSubscription, err := service.Subscribe(ctx, session, SubscriptionInput{SinkID: webhookSink.ID, EventType: OperationFailed})
	if err != nil {
		t.Fatal(err)
	}
	webhookRecord := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO notification_deliveries(id,subscription_id,event_record_id,created_at) VALUES($1,$2,$3,clock_timestamp())`, uuid.New(), webhookSubscription.ID, webhookRecord); err != nil {
		t.Fatal(err)
	}
	webhook.err = ErrUnavailable
	if err := dispatcher.Dispatch(ctx, outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: webhookSubscription.ID, NotificationEventRecordID: webhookRecord.String()}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("webhook error = %v", err)
	}
	if err := pool.QueryRow(ctx, `SELECT failed_at, delivered_at FROM notification_deliveries WHERE subscription_id=$1 AND event_record_id=$2`, webhookSubscription.ID, webhookRecord).Scan(&failed, &delivered); err != nil || failed == nil || delivered != nil {
		t.Fatalf("webhook failure: failed=%v delivered=%v err=%v", failed, delivered, err)
	}
}

type recordingEmailSender struct {
	message email.Message
	receipt email.Receipt
}

func (sender *recordingEmailSender) Send(_ context.Context, message email.Message) (email.Receipt, error) {
	sender.message = message
	return sender.receipt, nil
}

type recordingWebhookSender struct {
	hook Webhook
	body []byte
	err  error
	// afterSend runs once the send has happened, before Send returns.
	afterSend func()
}

func (sender *recordingWebhookSender) Send(_ context.Context, hook Webhook, body []byte) error {
	hook.Key = append([]byte(nil), hook.Key...)
	sender.hook, sender.body = hook, append([]byte(nil), body...)
	if sender.afterSend != nil {
		sender.afterSend()
	}
	return sender.err
}

type unavailableEmailSender struct{}

func (unavailableEmailSender) Send(context.Context, email.Message) (email.Receipt, error) {
	return email.Receipt{}, email.ErrUnavailable
}

type passthroughCipher struct{}

func (passthroughCipher) Seal(context.Context, string, []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{}, nil
}
func (passthroughCipher) Open(context.Context, string, endpointsecret.SealedValue) ([]byte, error) {
	return []byte("recipient@example.test"), nil
}
