package nodes_test

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

func TestViewWarnsOnceNoNodeHasHeldTheLeaseForAMinute(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness, digest := registryHarness(t)
	pool := harness.ApplicationPool()
	owner := seedOwner(ctx, t, pool)
	reader := nodes.NewReader(pool)
	node := serveNode(ctx, t, pool, nodeIdentity(digest))

	warned := func(step string) bool {
		t.Helper()
		view, err := reader.Read(ctx, owner)
		if err != nil {
			t.Fatalf("%s: Read() error = %v", step, err)
		}
		for _, warning := range view.Warnings {
			if warning != nodes.WarningNoLeaseHolder {
				t.Fatalf("%s: warnings = %v, want at most the lease warning", step, view.Warnings)
			}
		}
		return len(view.Warnings) == 1
	}
	set := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}

	// A lease no node has ever held is free since the first node started.
	if warned("a node that has just started") {
		t.Fatal("a node that has just started is warned that nothing holds the lease")
	}
	set(`UPDATE control_plane_nodes SET started_at = now() - interval '61 seconds' WHERE node_id = $1`, node.NodeID())
	if !warned("a lease never held, 61 seconds after the node started") {
		t.Fatal("no warning 61 seconds after the only node started without a lease holder")
	}

	// A lease that was held is free since it expired or was released.
	for _, step := range []struct {
		name   string
		sql    string
		warned bool
	}{
		{"held and unexpired", `UPDATE control_plane_leases SET holder_node_id = $1, generation = generation + 1, acquired_at = now(), expires_at = now() + interval '30 seconds' WHERE name = 'maintenance'`, false},
		{"expired 59 seconds ago", `UPDATE control_plane_leases SET holder_node_id = $1, expires_at = now() - interval '59 seconds' WHERE name = 'maintenance'`, false},
		{"expired 61 seconds ago", `UPDATE control_plane_leases SET holder_node_id = $1, expires_at = now() - interval '61 seconds' WHERE name = 'maintenance'`, true},
		{"released 59 seconds ago", `UPDATE control_plane_leases SET holder_node_id = NULL, expires_at = now() - interval '59 seconds' WHERE name = 'maintenance' AND $1::uuid IS NOT NULL`, false},
		{"released 61 seconds ago", `UPDATE control_plane_leases SET holder_node_id = NULL, expires_at = now() - interval '61 seconds' WHERE name = 'maintenance' AND $1::uuid IS NOT NULL`, true},
	} {
		set(step.sql, node.NodeID())
		if got := warned(step.name); got != step.warned {
			t.Fatalf("lease %s: warned = %v, want %v", step.name, got, step.warned)
		}
	}
}
