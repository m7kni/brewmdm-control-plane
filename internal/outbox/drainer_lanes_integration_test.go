package outbox_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

type webhookHoldingDispatcher struct {
	held    heldDispatcher
	audited chan struct{}
}

func (dispatcher webhookHoldingDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	if delivery.Topic == outbox.TopicAuditEventRecorded {
		dispatcher.audited <- struct{}{}
		return nil
	}
	return dispatcher.held.Dispatch(ctx, delivery)
}

type discardTelemetry struct{}

func (discardTelemetry) RecordOutboxDelivery(context.Context, outbox.DeliveryTelemetry) {}

// The audit wake-up halts remediation, so webhooks that do not answer must not
// hold it back, even when more of them are queued than there are workers.
func TestDrainerSlowWebhooksDoNotDelayTheAuditWakeup(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	harness := startOutboxSchema(t)
	enqueue := func(entry outbox.Event, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if err := storepkgWithTx(ctx, harness.ApplicationPool(), func(tx pgx.Tx) error {
			return outbox.NewPostgresStore().Enqueue(ctx, tx, entry)
		}); err != nil {
			t.Fatal(err)
		}
	}
	for range 10 {
		enqueue(outbox.NotificationDeliveryRequested("123e4567-e89b-42d3-a456-426614174001", "123e4567-e89b-42d3-a456-426614174002"))
	}
	dispatcher := webhookHoldingDispatcher{held: heldDispatcher{started: make(chan struct{}, 1), release: make(chan struct{})}, audited: make(chan struct{}, 1)}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: 10 * time.Millisecond, Lanes: outbox.ServingLanes(),
	}, dispatcher, discardTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	result := drainer.Start(ctx)
	select {
	case <-dispatcher.held.started:
	case <-ctx.Done():
		t.Fatal("no webhook dispatch started")
	}
	enqueue(outbox.AuditEventRecorded("123e4567-e89b-42d3-a456-426614174000"))
	select {
	case <-dispatcher.audited:
	case <-time.After(5 * time.Second):
		t.Error("the audit wake-up waited for the slow webhooks")
	}
	close(dispatcher.held.release)
	cancel()
	if err := <-result; err != nil {
		t.Fatalf("Run() = %v", err)
	}
}
