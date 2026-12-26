package fleetsim_test

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetsim"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The counter deliberately has no device or operation label. Isolate the
// process-wide meter from other fixtures, not the concurrent devices in Drive.
// Check it even when the first missing offer stops the test.
func expectFleetDeferrals(t *testing.T, wantBusy int64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	previous := otel.GetMeterProvider()
	otel.SetMeterProvider(provider)
	t.Cleanup(func() {
		otel.SetMeterProvider(previous)
		defer func() { _ = provider.Shutdown(context.Background()) }()
		var metrics metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &metrics); err != nil {
			t.Fatal(err)
		}
		var busy int64
		for _, scope := range metrics.ScopeMetrics {
			for _, m := range scope.Metrics {
				if m.Name != "brewmdm.delivery.deferred" {
					continue
				}
				sum, ok := m.Data.(metricdata.Sum[int64])
				if !ok {
					t.Fatalf("delivery deferrals: unexpected type %T", m.Data)
				}
				for _, point := range sum.DataPoints {
					reason, _ := point.Attributes.Value(attribute.Key("reason"))
					if reason.AsString() != "busy" {
						t.Errorf("unexpected delivery deferrals: %s=%d", reason.AsString(), point.Value)
					} else {
						busy += point.Value
					}
				}
			}
		}
		if busy != wantBusy {
			t.Errorf("busy delivery deferrals = %d, want %d", busy, wantBusy)
		}
	})
}

func TestFleetCountsOneDeferralPerBlockedDevice(t *testing.T) {
	const devices = 3
	expectFleetDeferrals(t, devices)
	ctx := t.Context()
	harness, store, fleet := startFleet(ctx, t, devices)
	created := createOperation(ctx, t, store, fleet, "blocked-fleet")
	writer, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writer.Rollback(context.Background()) }()
	if err := secrettarget.LockGroupWriter(ctx, writer); err != nil {
		t.Fatal(err)
	}
	silent := func(int) fleetsim.Behaviour { return fleetsim.BehaviourSilent }
	for _, outcome := range fleet.Drive(ctx, store, silent) {
		if outcome.Offered || !errors.Is(outcome.Err, command.ErrNotFound) {
			t.Fatalf("contended poll: offered=%t, error=%v, want no offer", outcome.Offered, outcome.Err)
		}
	}
	if err := writer.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if counts := readCounts(ctx, t, store, fleet, created); counts.Queued != devices {
		t.Fatalf("blocked fleet: %d queued, want %d", counts.Queued, devices)
	}
	if offers := fleetsim.OfferedEndpointIDs(fleet.Drive(ctx, store, silent)); len(offers) != devices {
		t.Fatalf("first poll after release: %d offers, want %d", len(offers), devices)
	}
}
