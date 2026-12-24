package rotation_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault/rotation"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesRunAScheduledRotationOnceAndAlarmOnce(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.schedule(1)
	x.age("1 month 1 hour")
	sweep := func(ctx context.Context, _ int, pool *pgxpool.Pool) (rotation.SweepResult, error) {
		return rotation.SweepSchedule(ctx, pool, true)
	}
	got := testdb.RaceTwoNodes(x.ctx, t, x.h, x.h.ApplicationPool(), "mdm_commands", sweep)
	rotations := x.scheduledRotations()
	if got[0].Scheduled+got[1].Scheduled != 1 || len(rotations) != 1 {
		t.Fatalf("scheduled by each node = %+v, rotations = %d, want one in all", got, len(rotations))
	}

	if reply := x.deliver(x.queue); reply.Command == nil {
		t.Fatal("scheduled rotation not delivered")
	}
	x.answer(rotations[0].command, "Error", map[string]any{"ErrorChain": []any{map[string]any{"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain"}}})
	got = testdb.RaceTwoNodes(x.ctx, t, x.h, x.h.ApplicationPool(), "mdm_filevault_rotation_alarms", sweep)
	if alarms := x.alarms(); got[0].Alarms+got[1].Alarms != 1 || len(alarms) != 1 {
		t.Fatalf("alarms by each node = %+v, recorded = %d, want one in all", got, len(alarms))
	}
}

func TestTwoNodesRotateARevealedKeyOnce(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	x.enrol(8191)
	x.escrowed()
	x.saveSetting("mdm.fileVault.rotateAfterReveal", "true")
	x.revealedAgo("2 hours")
	queued := testdb.RaceTwoNodes(x.ctx, t, x.h, x.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		return rotation.SweepAfterReveal(ctx, pool, true)
	})
	if rotations := x.scheduledRotations(); queued[0]+queued[1] != 1 || len(rotations) != 1 {
		t.Fatalf("queued by each node = %v, rotations = %d, want one in all", queued, len(rotations))
	}
}
