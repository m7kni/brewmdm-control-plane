package auth

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// These fixtures test authority and fan-out, not the runner's scheduling
// latency. Keep a finite cap and honour earlier caller deadlines as usual.
const fixtureEntryCap = 2 * time.Second

type deliveryFixtureKey struct{}

type deliveryFixture struct {
	checks, timeouts atomic.Int64
}

// NewDeliveryFixture gives one test's polls more time for authority checks. Count
// actual entry checks, not devices: a poll may check several entries or none.
// The process-wide deferral counter also sees unrelated parallel tests.
func NewDeliveryFixture(t testing.TB) func(context.Context) context.Context {
	t.Helper()
	fixture := new(deliveryFixture)
	t.Cleanup(func() {
		checks, timeouts := fixture.checks.Load(), fixture.timeouts.Load()
		t.Logf("delivery entry cap=%v timeout deferrals=%d/%d", fixtureEntryCap, timeouts, checks)
		if checks == 0 || timeouts != 0 {
			t.Errorf("want delivery checks without timeout deferrals, got %d/%d timeouts", timeouts, checks)
		}
	})
	return func(ctx context.Context) context.Context {
		return context.WithValue(ctx, deliveryFixtureKey{}, fixture)
	}
}

func deliveryFixtureFrom(ctx context.Context) *deliveryFixture {
	if !testing.Testing() {
		return nil
	}
	fixture, _ := ctx.Value(deliveryFixtureKey{}).(*deliveryFixture)
	return fixture
}

func (f *deliveryFixture) record(result *Delivery) {
	f.checks.Add(1)
	if result.Result == Defer && result.Reason == string(obs.DeliveryDeferredTimeout) {
		f.timeouts.Add(1)
	}
}
