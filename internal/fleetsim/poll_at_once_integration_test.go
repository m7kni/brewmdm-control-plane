package fleetsim_test

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/campaign"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetsim"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type statementCounter struct{ count atomic.Int64 }

func (counter *statementCounter) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	counter.count.Add(1)
	return ctx
}

func (*statementCounter) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Every device with work gets it at its next poll, however many devices are at
// work already, and one poll costs the same whatever that number is.
func TestDevicesThatPollAtOnceAllGetTheirWork(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	const devices = 1000
	harness, commands, fleet := startFleet(ctx, t, devices)
	created, err := campaign.NewStore(harness.ApplicationPool(), commands).Create(ctx, campaign.CreateInput{
		OwnerUserID: fleet.OwnerUserID, SessionID: fleet.SessionID,
		IdempotencyDigest:          digestBytes("fleetsim-poll-at-once-idempotency"),
		RequestFingerprint:         digestBytes("fleetsim-poll-at-once-request"),
		Operation:                  protocol.HomebrewPolicyOperationV1Install,
		Target:                     protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:          fleet.EndpointIDs(),
		CumulativeStageBasisPoints: []uint64{protocol.OperationCampaignV1StagedRatioBasisPointsDenominator},
	})
	if err != nil {
		t.Fatal(err)
	}
	counter := &statementCounter{}
	config := harness.ApplicationPool().Config()
	config.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	counted := command.NewStore(pool)
	poll := func(device int) int64 {
		t.Helper()
		before := counter.count.Load()
		if _, err := counted.NextOffer(ctx, fleet.Bindings[device]); err != nil {
			t.Fatalf("poll of device %d: %v", device, err)
		}
		return counter.count.Load() - before
	}

	alone := poll(0)
	start := time.Now()
	offers := fleet.Drive(ctx, counted, func(index int) fleetsim.Behaviour {
		if index == 0 || index == devices-1 {
			return fleetsim.BehaviourOffline
		}
		return fleetsim.BehaviourSilent
	})
	t.Logf("%d polls at once: %s", devices-2, time.Since(start))
	refused := slices.DeleteFunc(offers, func(outcome fleetsim.Outcome) bool {
		return outcome.Offered || outcome.Behaviour == fleetsim.BehaviourOffline
	})
	if len(refused) != 0 {
		t.Fatalf("%d of %d devices that polled at once got no work, the first with: %v", len(refused), devices-2, refused[0].Err)
	}
	if last := poll(devices - 1); last != alone {
		t.Errorf("a poll took %d statements with %d devices at work, %d with none", last, devices-1, alone)
	}
	t.Logf("one poll: %d statements", alone)
	assertGlobalActiveTargets(ctx, t, harness, devices)
	assertExactlyOnceCampaignTargets(ctx, t, harness, created, fleet.EndpointIDs())
}
