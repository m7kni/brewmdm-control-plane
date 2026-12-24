package nodes_test

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

func startedAgo(ctx context.Context, t *testing.T, pool *pgxpool.Pool, id uuid.UUID, ago string) {
	t.Helper()
	tag, err := pool.Exec(ctx, `UPDATE control_plane_nodes SET started_at = now() - $2::interval WHERE node_id = $1`, id, ago)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("move start of %s: rows = %d, error = %v", id, tag.RowsAffected(), err)
	}
}

// A node that recorded why it stopped left on purpose. Once it is no longer
// live it is not part of the deployment, even if its row outlived the process.
func TestViewLeavesOutANodeThatStoppedOnPurpose(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	survivor := serveNode(ctx, t, pool, nodeIdentity(digest))
	for _, reason := range []nodes.DrainReason{nodes.DrainShutdown, nodes.DrainSuperseded} {
		gone := serveNode(ctx, t, pool, nodeIdentity(digest))
		if err := gone.BeginDrain(ctx, reason); err != nil {
			t.Fatal(err)
		}
		lastSeen(ctx, t, pool, gone.NodeID(), "45 seconds")
	}
	stopping := serveNode(ctx, t, pool, nodeIdentity(digest))
	if err := stopping.BeginDrain(ctx, nodes.DrainShutdown); err != nil {
		t.Fatal(err)
	}

	view, err := nodes.NewReader(pool).Read(ctx, owner)
	if err != nil {
		t.Fatalf("Read() error = %v", err)
	}
	if len(view.Nodes) != 2 || !findNode(t, view, survivor.NodeID()).Live || findNode(t, view, stopping.NodeID()).State != "draining" {
		t.Fatalf("view = %#v, want the survivor and the node still stopping", view.Nodes)
	}
}

// A node that vanished without draining is a fault until a node started after
// it was last seen has served for 15 minutes. A node that was already running
// beside it replaces nothing, however long it has served.
func TestTheSweepRemovesAVanishedNodeOnlyOnceAReplacementHasServed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, step := range map[string]struct {
		lostSeen, otherStarted string
		removed                bool
	}{
		"the other of two running nodes":   {lostSeen: "20 minutes", otherStarted: "2 hours", removed: false},
		"a replacement serving 14 minutes": {lostSeen: "20 minutes", otherStarted: "14 minutes", removed: false},
		"a replacement serving 16 minutes": {lostSeen: "20 minutes", otherStarted: "16 minutes", removed: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			harness, digest := registryHarness(t)
			pool := harness.ApplicationPool()
			owner := seedOwner(ctx, t, pool)
			lost := serveNode(ctx, t, pool, nodeIdentity(digest))
			startedAgo(ctx, t, pool, lost.NodeID(), "3 hours")
			lastSeen(ctx, t, pool, lost.NodeID(), step.lostSeen)
			other := serveNode(ctx, t, pool, nodeIdentity(digest))
			startedAgo(ctx, t, pool, other.NodeID(), step.otherStarted)

			if err := nodes.RemoveStaleNodesForTest(ctx, leaseFor(t, other)); err != nil {
				t.Fatal(err)
			}
			view, err := nodes.NewReader(pool).Read(ctx, owner)
			if err != nil {
				t.Fatalf("Read() error = %v", err)
			}
			if step.removed {
				if len(view.Nodes) != 1 {
					t.Fatalf("view = %#v, want the vanished node removed", view.Nodes)
				}
				return
			}
			if len(view.Nodes) != 2 || findNode(t, view, lost.NodeID()).Live {
				t.Fatalf("view = %#v, want the vanished node listed as not live", view.Nodes)
			}
		})
	}
}
