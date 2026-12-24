package nodes_test

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

type storedLease struct {
	holder       *uuid.UUID
	generation   int64
	secondsLeft  *float64
	acquiredOnce bool
}

func readLease(ctx context.Context, t *testing.T, pool *pgxpool.Pool) storedLease {
	t.Helper()
	var lease storedLease
	if err := pool.QueryRow(ctx, `SELECT holder_node_id, generation, extract(epoch FROM expires_at - now())::float8, acquired_at IS NOT NULL
  FROM control_plane_leases WHERE name = 'maintenance'`).Scan(&lease.holder, &lease.generation, &lease.secondsLeft, &lease.acquiredOnce); err != nil {
		t.Fatalf("read the maintenance lease: %v", err)
	}
	return lease
}

func (lease storedLease) heldBy(id uuid.UUID) bool {
	return lease.holder != nil && *lease.holder == id && lease.secondsLeft != nil && *lease.secondsLeft > 0
}

func leaseFor(t *testing.T, registry *nodes.Registry) *nodes.Lease {
	t.Helper()
	lease, err := nodes.NewLease(registry)
	if err != nil {
		t.Fatalf("NewLease() error = %v", err)
	}
	return lease
}

// marker is a singleton runner that only counts: how often the lease started
// it, and how many copies ran at once.
type marker struct {
	running, most, starts atomic.Int64
	started               chan struct{}
}

func newMarker() *marker { return &marker{started: make(chan struct{}, 8)} }

func (marker *marker) run(ctx context.Context) error {
	now := marker.running.Add(1)
	for {
		most := marker.most.Load()
		if now <= most || marker.most.CompareAndSwap(most, now) {
			break
		}
	}
	marker.starts.Add(1)
	marker.started <- struct{}{}
	<-ctx.Done()
	marker.running.Add(-1)
	return nil
}

func waitFor(t *testing.T, within time.Duration, what string, signal <-chan struct{}) time.Duration {
	t.Helper()
	began := time.Now()
	select {
	case <-signal:
		return time.Since(began)
	case <-time.After(within):
		t.Fatalf("%s did not happen within %s", what, within)
		return 0
	}
}

func TestLeaseStatementsGiveTheLeaseToOneNodeAtATimeOnTheDatabaseClock(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	first := serveNode(ctx, t, pool, nodeIdentity(digest))
	second := serveNode(ctx, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-b" }))
	firstLease, secondLease := leaseFor(t, first), leaseFor(t, second)

	generation, held, err := nodes.AcquireLeaseForTest(ctx, firstLease)
	if err != nil || !held || generation != 1 {
		t.Fatalf("first acquire = generation %d, held %v, %v; want generation 1", generation, held, err)
	}
	stored := readLease(ctx, t, pool)
	if !stored.heldBy(first.NodeID()) || *stored.secondsLeft > 30 || *stored.secondsLeft < 25 || !stored.acquiredOnce {
		t.Fatalf("stored lease = %#v with %v seconds left, want the first node for 30 seconds", stored, stored.secondsLeft)
	}
	if _, held, err := nodes.AcquireLeaseForTest(ctx, secondLease); err != nil || held {
		t.Fatalf("second node acquired a held lease: held %v, %v", held, err)
	}

	// A renewal extends the lease from the database's present time.
	if _, err := pool.Exec(ctx, `UPDATE control_plane_leases SET expires_at = now() + interval '3 seconds' WHERE name = 'maintenance'`); err != nil {
		t.Fatal(err)
	}
	if held, err := nodes.RenewLeaseForTest(ctx, firstLease, generation); err != nil || !held {
		t.Fatalf("renewal by the holder = %v, %v", held, err)
	}
	if stored := readLease(ctx, t, pool); !stored.heldBy(first.NodeID()) || *stored.secondsLeft < 25 || stored.generation != 1 {
		t.Fatalf("renewed lease = %#v with %v seconds left, want 30 seconds at generation 1", stored, stored.secondsLeft)
	}
	if held, err := nodes.RenewLeaseForTest(ctx, secondLease, generation); err != nil || held {
		t.Fatalf("a node that does not hold the lease renewed it: %v, %v", held, err)
	}

	// An expired lease goes to the next node that asks, at a new generation. The
	// old holder can then neither renew nor release it.
	if _, err := pool.Exec(ctx, `UPDATE control_plane_leases SET expires_at = now() - interval '1 second' WHERE name = 'maintenance'`); err != nil {
		t.Fatal(err)
	}
	taken, held, err := nodes.AcquireLeaseForTest(ctx, secondLease)
	if err != nil || !held || taken != 2 {
		t.Fatalf("takeover = generation %d, held %v, %v; want generation 2", taken, held, err)
	}
	if held, err := nodes.RenewLeaseForTest(ctx, firstLease, generation); err != nil || held {
		t.Fatalf("the old holder renewed a lease another node took: %v, %v", held, err)
	}
	if err := nodes.ReleaseLeaseForTest(ctx, firstLease, generation); err != nil {
		t.Fatal(err)
	}
	if stored := readLease(ctx, t, pool); !stored.heldBy(second.NodeID()) {
		t.Fatalf("the old holder released the new holder's lease: %#v", stored)
	}

	// A release frees the lease at once and dates it from the release.
	if err := nodes.ReleaseLeaseForTest(ctx, secondLease, taken); err != nil {
		t.Fatal(err)
	}
	if stored := readLease(ctx, t, pool); stored.holder != nil || stored.secondsLeft == nil || *stored.secondsLeft > 0 || *stored.secondsLeft < -5 {
		t.Fatalf("released lease = %#v with %v seconds left, want no holder and an expiry at the release", stored, stored.secondsLeft)
	}

	// A node built for another schema never gets the lease, even when it is free.
	other := serveNode(ctx, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) {
		identity.SchemaDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	}))
	if _, held, err := nodes.AcquireLeaseForTest(ctx, leaseFor(t, other)); err != nil || held {
		t.Fatalf("a node on another schema acquired the lease: held %v, %v", held, err)
	}
	if generation, held, err := nodes.AcquireLeaseForTest(ctx, firstLease); err != nil || !held || generation != 3 {
		t.Fatalf("acquire of the freed lease = generation %d, held %v, %v; want generation 3", generation, held, err)
	}
}

func TestASingleNodeTakesTheLeaseOnItsFirstAttemptAndReleasesItOnACleanStop(t *testing.T) {
	t.Parallel()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	background := context.Background()
	owner := seedOwner(background, t, pool)
	stale := serveNode(background, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-old" }))
	recent := serveNode(background, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-idle" }))
	lastSeen(background, t, pool, stale.NodeID(), "25 hours")
	lastSeen(background, t, pool, recent.NodeID(), "23 hours")
	node := serveNode(background, t, pool, nodeIdentity(digest))

	ctx, cancel := context.WithCancel(background)
	defer cancel()
	work, lease := newMarker(), leaseFor(t, node)
	finished := make(chan error, 1)
	go func() { finished <- lease.Run(ctx, work.run) }()
	// The first attempt is made at once: well inside one retry interval.
	if took := waitFor(t, nodes.LeaseRenewInterval/2, "the first run of the scheduled work", work.started); took >= nodes.LeaseRenewInterval/2 {
		t.Fatalf("the scheduled work started after %s", took)
	}
	if stored := readLease(background, t, pool); !stored.heldBy(node.NodeID()) || stored.generation != 1 {
		t.Fatalf("stored lease = %#v, want this node at generation 1", stored)
	}
	view, err := nodes.NewReader(pool).Read(background, owner)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if view.MaintenanceLease.HolderNodeID == nil || *view.MaintenanceLease.HolderNodeID != node.NodeID().String() || !findNode(t, view, node.NodeID()).HoldsMaintenanceLease {
		t.Fatalf("view = %#v, want this node shown as the lease holder", view)
	}

	// Taking the lease removes the rows nothing has refreshed for a day.
	deadline := time.Now().Add(5 * time.Second)
	for readNode(background, t, pool, stale.NodeID()).found {
		if time.Now().After(deadline) {
			t.Fatal("the lease holder left a row not seen for 25 hours")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !readNode(background, t, pool, recent.NodeID()).found {
		t.Fatal("the lease holder removed a row seen 23 hours ago")
	}

	cancel()
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("Run() = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run() did not return after its context ended")
	}
	if stored := readLease(background, t, pool); stored.holder != nil || stored.secondsLeft == nil || *stored.secondsLeft > 0 {
		t.Fatalf("lease after a clean stop = %#v with %v seconds left, want it free", stored, stored.secondsLeft)
	}
	if work.running.Load() != 0 || work.starts.Load() != 1 {
		t.Fatalf("scheduled work: %d running after the stop, %d starts", work.running.Load(), work.starts.Load())
	}
}

func TestWhenTheHolderDiesAnotherNodeRunsTheScheduledWorkWithinFortyFiveSeconds(t *testing.T) {
	t.Parallel()
	background := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	// The first node has its own connections, so the test can cut them.
	firstPool, err := pgxpool.NewWithConfig(background, pool.Config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(firstPool.Close)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	first, err := nodes.NewRegistry(firstPool, nodeIdentity(digest), logger)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Register(background); err != nil {
		t.Fatal(err)
	}
	if err := first.MarkServing(background); err != nil {
		t.Fatal(err)
	}
	second := serveNode(background, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-b" }))

	// One marker for both nodes: its high-water mark is how many nodes ran the
	// scheduled work at the same moment.
	work, firstLease, secondLease := newMarker(), leaseFor(t, first), leaseFor(t, second)
	firstCtx, killFirst := context.WithCancel(background)
	defer killFirst()
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		// This node is killed mid-run, so how its run ends is not checked.
		_ = firstLease.Run(firstCtx, work.run)
	}()
	waitFor(t, nodes.LeaseRenewInterval/2, "the first node's run of the scheduled work", work.started)

	secondCtx, stopSecond := context.WithCancel(background)
	defer stopSecond()
	secondDone := make(chan error, 1)
	go func() { secondDone <- secondLease.Run(secondCtx, work.run) }()
	// The second node asks at once and gets nothing.
	select {
	case <-work.started:
		t.Fatal("the second node ran the scheduled work while the first held the lease")
	case <-time.After(2 * time.Second):
	}
	if stored := readLease(background, t, pool); !stored.heldBy(first.NodeID()) || stored.generation != 1 {
		t.Fatalf("stored lease = %#v, want the first node at generation 1", stored)
	}

	// Kill the first node without a clean stop: it loses the database first, so
	// it can neither renew nor release, and then the process ends.
	firstPool.Close()
	killed := time.Now()
	killFirst()
	select {
	case <-firstDone:
	case <-time.After(15 * time.Second):
		t.Fatal("the killed node's lease loop did not end")
	}
	if stored := readLease(background, t, pool); !stored.heldBy(first.NodeID()) {
		t.Fatalf("stored lease after the kill = %#v, want the dead node still named until the lease expires", stored)
	}

	waitFor(t, 45*time.Second-time.Since(killed), "the second node's run of the scheduled work", work.started)
	if took := time.Since(killed); took > 45*time.Second {
		t.Fatalf("the second node took over after %s", took)
	}
	if stored := readLease(background, t, pool); !stored.heldBy(second.NodeID()) || stored.generation != 2 {
		t.Fatalf("stored lease = %#v, want the second node at generation 2", stored)
	}
	if most := work.most.Load(); most != 1 {
		t.Fatalf("%d nodes ran the scheduled work at once", most)
	}

	stopSecond()
	select {
	case err := <-secondDone:
		if err != nil {
			t.Fatalf("second Run() = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second node's lease loop did not end")
	}
}

// A holder that comes back after a day without a heartbeat may sweep before its
// heartbeat catches up. Deleting its own row would free the lease it just took
// while its scheduled work runs.
func TestTheStaleNodeSweepKeepsTheHoldersOwnRow(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	holder := serveNode(ctx, t, pool, nodeIdentity(digest))
	gone := serveNode(ctx, t, pool, nodeIdentity(digest, func(identity *nodes.Identity) { identity.HostLabel = "node-b" }))
	lease := leaseFor(t, holder)
	if _, held, err := nodes.AcquireLeaseForTest(ctx, lease); err != nil || !held {
		t.Fatalf("acquire = %v, %v", held, err)
	}
	lastSeen(ctx, t, pool, holder.NodeID(), "25 hours")
	lastSeen(ctx, t, pool, gone.NodeID(), "25 hours")
	if err := nodes.RemoveStaleNodesForTest(ctx, lease); err != nil {
		t.Fatal(err)
	}
	if readNode(ctx, t, pool, gone.NodeID()).found || !readNode(ctx, t, pool, holder.NodeID()).found {
		t.Fatal("the sweep must remove the other stale node and keep its own")
	}
	if stored := readLease(ctx, t, pool); !stored.heldBy(holder.NodeID()) {
		t.Fatalf("stored lease = %#v, want the sweeping node still holding it", stored)
	}
}
