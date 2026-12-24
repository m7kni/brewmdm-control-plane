package outbox_test

import (
	"context"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

type heldDispatcher struct {
	started chan struct{}
	release chan struct{}
}

func (dispatcher heldDispatcher) Dispatch(ctx context.Context, _ outbox.Delivery) error {
	select {
	case dispatcher.started <- struct{}{}:
	default:
	}
	select {
	case <-dispatcher.release:
	case <-ctx.Done():
	}
	return ctx.Err()
}

// A delivery waiting on a remote receiver must not hold up scheduled work.
func TestDrainerRunsScheduledWorkWhileADeliveryIsSlow(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	harness := startOutboxSchema(t)
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())
	dispatcher := heldDispatcher{started: make(chan struct{}, 1), release: make(chan struct{})}
	prepared := make(chan struct{}, 1)
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{
		Lease: time.Minute, PollInterval: 10 * time.Millisecond,
		Prepare: func(context.Context) (bool, error) {
			select {
			case prepared <- struct{}{}:
			default:
			}
			return false, nil
		},
	}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	result := drainer.Start(ctx)
	select {
	case <-dispatcher.started:
	case <-ctx.Done():
		t.Fatal("no dispatch started")
	}
	// Discard any run from before the delivery was claimed.
	select {
	case <-prepared:
	default:
	}
	select {
	case <-prepared:
	case <-time.After(5 * time.Second):
		t.Error("scheduled work waited for the slow delivery")
	}
	close(dispatcher.release)
	cancel()
	if err := <-result; err != nil {
		t.Fatalf("Run() = %v", err)
	}
}
