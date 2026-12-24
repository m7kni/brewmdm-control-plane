package notification

import (
	"context"
	"crypto/rand"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

type automationFixture struct {
	harness    *testdb.Harness
	service    *Service
	session    auth.Session
	sender     *recordingWebhookSender
	dispatcher *Dispatcher
}

func newAutomationFixture(t *testing.T) (context.Context, *automationFixture) {
	t.Helper()
	ctx := context.Background()
	harness := testdb.StartWithSchema(t, fullSchemaSource(t))
	cipher, err := endpointsecret.NewAESGCMCipher(staticDEKProvider{key: make([]byte, 32)}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewService(harness.ApplicationPool(), cipher)
	if err != nil {
		t.Fatal(err)
	}
	sender := &recordingWebhookSender{}
	dispatcher := &Dispatcher{pool: harness.ApplicationPool(), cipher: cipher, sender: sender, emailSender: unavailableEmailSender{}, emailFrom: email.Address{Address: "sender@example.test"}, publicOrigin: "https://console.example.test"}
	return ctx, &automationFixture{harness: harness, service: service, session: seedNotificationOwner(ctx, t, harness), sender: sender, dispatcher: dispatcher}
}

func (f *automationFixture) subscribedSink(ctx context.Context, t *testing.T, input SinkInput, event EventType) (SinkView, SubscriptionView) {
	t.Helper()
	sink, err := f.service.CreateSink(ctx, f.session, input)
	if err != nil {
		t.Fatalf("CreateSink(%s)=%v", input.Kind, err)
	}
	subscription, err := f.service.Subscribe(ctx, f.session, SubscriptionInput{SinkID: sink.ID, EventType: event})
	if err != nil {
		t.Fatal(err)
	}
	return sink, subscription
}

func deliveryFor(subscription SubscriptionView, record string) outbox.Delivery {
	return outbox.Delivery{Topic: outbox.TopicNotificationDeliveryRequested, NotificationSubscriptionID: subscription.ID, NotificationEventRecordID: record}
}
