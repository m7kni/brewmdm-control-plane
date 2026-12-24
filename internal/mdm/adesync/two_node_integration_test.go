package adesync

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The gate is the run record, written after a node has read the sync as due
// and before it takes the appointment.
func TestTwoNodesAdmitOneScheduledSync(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h, _ := database(t)
	var syncs atomic.Int32
	ran := testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_ade_scheduled_syncs", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
		publisher, err := notification.NewPublisher(pool)
		if err != nil {
			return false, err
		}
		runner, err := NewScheduleRunner(pool, publisher)
		if err != nil {
			return false, err
		}
		return runner.RunDue(ctx, Binding{"server", "v1"}, func(context.Context) (SyncSummary, error) {
			syncs.Add(1)
			return SyncSummary{}, nil
		})
	})
	if ran[0] == ran[1] || syncs.Load() != 1 {
		t.Fatalf("nodes that synced = %v, syncs = %d, want one of each", ran, syncs.Load())
	}
}
