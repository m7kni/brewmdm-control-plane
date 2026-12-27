package fleetsim_test

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetsim"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// fleetSize is deliberately small enough to keep the default test run quick
// while still being large enough that a batching or roll-up bug cannot hide
// behind a count of one. Ceiling behaviour is asserted separately at the real
// protocol limit.
const fleetSize = 12

func TestFleetFansOutToEveryTargetExactlyOnce(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	harness, store, fleet := startFleet(ctx, t, fleetSize)

	created := createOperation(ctx, t, store, fleet, "fan-out")
	if len(created.Targets) != fleetSize {
		t.Fatalf("created targets = %d, want %d", len(created.Targets), fleetSize)
	}

	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	outcomes := fleet.Drive(pollCtx, store, func(int) fleetsim.Behaviour { return fleetsim.BehaviourFail })
	// A poll can see no offer because work was deferred, closed or never
	// queued. Compare the durable attempts with the authority decisions, not
	// just the number of responses observed by the simulated endpoints.
	var attempts, allowed, distinctAllowed, queued, closed int
	if err := harness.AdminPool().QueryRow(ctx, `SELECT
		(SELECT count(*) FROM operation_delivery_attempts WHERE operation_id=$1),
		count(*) FILTER (WHERE data->>'reason'='allowed'),
		count(DISTINCT data->>'target') FILTER (WHERE data->>'reason'='allowed'),
		(SELECT count(*) FROM operation_targets WHERE operation_id=$1 AND state='queued'),
		count(*) FILTER (WHERE data->>'reason'<>'allowed')
		FROM audit_events WHERE event_type='access.delivery.decision' AND subject_id=$1`, created.Request.OperationID).
		Scan(&attempts, &allowed, &distinctAllowed, &queued, &closed); err != nil {
		t.Fatal(err)
	}
	if err := fleetsim.FirstError(outcomes); err != nil {
		t.Fatalf("drive fleet: %v (attempts=%d allowed=%d distinct=%d queued=%d closed=%d)", err, attempts, allowed, distinctAllowed, queued, closed)
	}
	if attempts != fleetSize || allowed != fleetSize || distinctAllowed != fleetSize || queued != 0 || closed != 0 {
		t.Fatalf("want one authorised attempt per endpoint: attempts=%d allowed=%d distinct=%d queued=%d closed=%d", attempts, allowed, distinctAllowed, queued, closed)
	}

	offered := fleetsim.OfferedEndpointIDs(outcomes)
	if len(offered) != fleetSize {
		t.Fatalf("offered endpoints = %d, want %d", len(offered), fleetSize)
	}
	seen := map[string]int{}
	for _, endpointID := range offered {
		seen[endpointID]++
	}
	if len(seen) != fleetSize {
		t.Fatalf("distinct offered endpoints = %d, want %d", len(seen), fleetSize)
	}
	for endpointID, count := range seen {
		if count != 1 {
			t.Fatalf("endpoint %s collected %d offers, want exactly 1", endpointID, count)
		}
	}

	counts := readCounts(ctx, t, store, fleet, created)
	if counts.Failed != fleetSize {
		t.Fatalf("failed targets = %d, want %d (counts %+v)", counts.Failed, fleetSize, counts)
	}
}

func TestFleetRollsUpMixedTerminalOutcomes(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	_, store, fleet := startFleet(ctx, t, fleetSize)
	created := createOperation(ctx, t, store, fleet, "mixed-outcomes")

	// Four distinct populations, so no bucket can hide a mis-attributed target:
	// terminal failures, endpoints that acknowledge then die, endpoints that
	// take the offer and vanish, and endpoints that never poll.
	behaviours := []fleetsim.Behaviour{
		fleetsim.BehaviourFail, fleetsim.BehaviourAbandon,
		fleetsim.BehaviourSilent, fleetsim.BehaviourOffline,
	}
	expected := map[fleetsim.Behaviour]int64{}
	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	outcomes := fleet.Drive(pollCtx, store, func(index int) fleetsim.Behaviour {
		return behaviours[index%len(behaviours)]
	})
	for index := range fleetSize {
		expected[behaviours[index%len(behaviours)]]++
	}
	if err := fleetsim.FirstError(outcomes); err != nil {
		t.Fatalf("drive fleet: %v", err)
	}

	counts := readCounts(ctx, t, store, fleet, created)
	if counts.Failed != expected[fleetsim.BehaviourFail] {
		t.Errorf("failed = %d, want %d (counts %+v)", counts.Failed, expected[fleetsim.BehaviourFail], counts)
	}
	if counts.Acknowledged != expected[fleetsim.BehaviourAbandon] {
		t.Errorf("acknowledged = %d, want %d (counts %+v)", counts.Acknowledged, expected[fleetsim.BehaviourAbandon], counts)
	}
	if counts.Offered != expected[fleetsim.BehaviourSilent] {
		t.Errorf("offered = %d, want %d (counts %+v)", counts.Offered, expected[fleetsim.BehaviourSilent], counts)
	}
	if counts.Queued != expected[fleetsim.BehaviourOffline] {
		t.Errorf("queued = %d, want %d (counts %+v)", counts.Queued, expected[fleetsim.BehaviourOffline], counts)
	}

	total := counts.Queued + counts.Offered + counts.Acknowledged + counts.Running +
		counts.Succeeded + counts.Failed + counts.Cancelled + counts.Expired + counts.AuthorityRevoked
	if total != fleetSize {
		t.Fatalf("target states sum to %d, want %d (counts %+v)", total, fleetSize, counts)
	}
}

// Driving each endpoint once cannot prove exactly-once delivery, because a
// single poll trivially yields at most one offer. The property that matters is
// that re-polling under a live lease returns the SAME canonical offer rather
// than minting a second delivery attempt — otherwise a flapping endpoint would
// silently multiply work across the fleet.
func TestFleetRepollUnderLiveLeaseReturnsTheSameOfferNotASecondAttempt(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, store, fleet := startFleet(ctx, t, fleetSize)
	createOperation(ctx, t, store, fleet, "repoll")

	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	attempts := map[string]struct{}{}
	for _, binding := range fleet.Bindings {
		first, err := store.NextOffer(pollCtx, binding)
		if err != nil {
			t.Fatalf("first NextOffer for %s: %v", binding.EndpointID, err)
		}
		second, err := store.NextOffer(pollCtx, binding)
		if err != nil {
			t.Fatalf("second NextOffer for %s: %v", binding.EndpointID, err)
		}
		if second.DeliveryAttemptID != first.DeliveryAttemptID {
			t.Fatalf("endpoint %s re-poll minted attempt %s, want the original %s",
				binding.EndpointID, second.DeliveryAttemptID, first.DeliveryAttemptID)
		}
		if second.OfferDigest != first.OfferDigest {
			t.Fatalf("endpoint %s re-poll changed offer digest", binding.EndpointID)
		}
		attempts[first.DeliveryAttemptID] = struct{}{}
	}

	// Every endpoint must hold its own attempt; a shared attempt identifier
	// would mean two endpoints were handed the same unit of work.
	if len(attempts) != fleetSize {
		t.Fatalf("distinct delivery attempts = %d, want %d", len(attempts), fleetSize)
	}
}

func TestFleetRejectsMoreTargetsThanTheProtocolCeiling(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ceiling := int(protocol.OperationCommandOperationTargets)
	_, store, fleet := startFleet(ctx, t, ceiling+1)

	// The ceiling itself must be accepted, so the rejection below is proven to
	// be about the limit rather than about large fleets in general.
	atCeiling := operationInput(fleet, fleet.EndpointIDs()[:ceiling], "at-ceiling")
	if _, err := store.Create(ctx, atCeiling); err != nil {
		t.Fatalf("Create() at ceiling %d error = %v, want success", ceiling, err)
	}

	overCeiling := operationInput(fleet, fleet.EndpointIDs(), "over-ceiling")
	if _, err := store.Create(ctx, overCeiling); !errors.Is(err, command.ErrInvalid) {
		t.Fatalf("Create() with %d targets error = %v, want ErrInvalid", ceiling+1, err)
	}
}

func TestFleetSurvivesConcurrentTerminalReportsWithoutLosingTargets(t *testing.T) {
	expectFleetDeferrals(t, 0)
	ctx := context.Background()
	_, store, fleet := startFleet(ctx, t, fleetSize)
	created := createOperation(ctx, t, store, fleet, "concurrent-terminal")

	// Every endpoint races to a terminal report at once. This is the
	// contention case a real fleet produces and a serialised loop never does.
	pollCtx := auth.NewDeliveryFixture(t)(ctx)
	outcomes := fleet.Drive(pollCtx, store, func(int) fleetsim.Behaviour { return fleetsim.BehaviourFail })
	if err := fleetsim.FirstError(outcomes); err != nil {
		t.Fatalf("concurrent terminal reports: %v", err)
	}
	for _, outcome := range outcomes {
		if !outcome.Terminal {
			t.Fatalf("endpoint %s did not reach terminal state", outcome.EndpointID)
		}
	}

	counts := readCounts(ctx, t, store, fleet, created)
	if counts.Failed != fleetSize || counts.Queued != 0 || counts.Offered != 0 || counts.Acknowledged != 0 {
		t.Fatalf("counts after concurrent terminal reports = %+v, want %d failed and nothing in flight", counts, fleetSize)
	}
}

func startFleet(ctx context.Context, t *testing.T, size int) (*testdb.Harness, *command.Store, *fleetsim.Fleet) {
	t.Helper()
	harness := startSchema(t)
	fleet, err := fleetsim.Seed(ctx, harness.ApplicationPool(), size)
	if err != nil {
		t.Fatalf("Seed(%d) error = %v", size, err)
	}
	if fleet.Size() != size {
		t.Fatalf("fleet size = %d, want %d", fleet.Size(), size)
	}
	return harness, command.NewStore(harness.ApplicationPool()), fleet
}

func createOperation(ctx context.Context, t *testing.T, store *command.Store, fleet *fleetsim.Fleet, key string) command.CreateResult {
	t.Helper()
	created, err := store.Create(ctx, operationInput(fleet, fleet.EndpointIDs(), key))
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	return created
}

func operationInput(fleet *fleetsim.Fleet, targets []string, key string) command.CreateInput {
	return command.CreateInput{
		OwnerUserID:        fleet.OwnerUserID,
		SessionID:          fleet.SessionID,
		IdempotencyDigest:  digestBytes("fleetsim-idempotency-" + key),
		RequestFingerprint: digestBytes("fleetsim-request-" + key),
		Operation:          protocol.HomebrewPolicyOperationV1Install,
		Target:             protocol.HomebrewPackageReferenceV1{Kind: protocol.HomebrewPackageKindV1Formula, Identity: "homebrew/core/sl"},
		TargetEndpointIDs:  targets,
	}
}

func readCounts(ctx context.Context, t *testing.T, store *command.Store, fleet *fleetsim.Fleet, created command.CreateResult) command.TargetCounts {
	t.Helper()
	view, err := store.Read(ctx, command.ReadInput{
		OwnerUserID: fleet.OwnerUserID,
		SessionID:   fleet.SessionID,
		OperationID: created.Request.OperationID,
		PageItems:   protocol.OperationCommandOperationTargets,
	})
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	return view.Counts
}

func startSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || len(name) < len(".sql") || name[len(name)-len(".sql"):] != ".sql" {
			continue
		}
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- test-owned schema directory.
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	if _, err := fs.ReadDir(files, "."); err != nil {
		t.Fatal(err)
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func digestBytes(value string) []byte {
	sum := sha256.Sum256([]byte(value))
	return sum[:]
}
