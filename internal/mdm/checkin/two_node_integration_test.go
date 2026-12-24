package checkin

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesReleaseAHeldMacOnce(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	graph, enrolment := newProfileHoldGraph(ctx, t, "", false)
	assignHoldProfile(ctx, t, graph, enrolment, "com.example.hold.two-nodes")
	sendAwaiting(ctx, t, graph, "awaiting")
	backdateHold(ctx, t, graph, enrolment, 31*time.Minute)
	testdb.RaceTwoNodes(ctx, t, graph.f.h, graph.f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (struct{}, error) {
		return struct{}{}, NewHeldReleaseSweeper(pool, true, false).Sweep(ctx)
	})
	requireDeviceConfigured(ctx, t, graph, 1, "after two nodes swept")
	if events := releaseTimeoutEvents(ctx, t, graph, enrolment); len(events) != 1 {
		t.Fatalf("timeout recorded %d times, want once", len(events))
	}
}
