package maintenance

import (
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/retention"
)

func TestFleetTransientCatchUp(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, pool := t.Context(), h.ApplicationPool()
	seedExpiredExports(ctx, t, h, 5)
	task := TransientRetentionTask{Service: retention.NewService(pool, maintenanceRetentionAppender{}), Pool: pool}
	schedule := Schedule{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 2}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{schedule}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	live := &liveValues{}
	live.set(schedule, nil)
	scheduler.WithLiveSchedules(live.source)
	for i, want := range []int{3, 1, 0} {
		if err := scheduler.rescheduleLive(ctx, i == 0); err != nil {
			t.Fatal(err)
		}
		if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
			t.Fatalf("pass %d ran=%v error=%v", i+1, ran, err)
		}
		if got := countExports(ctx, t, pool); got != want {
			t.Fatalf("pass %d left %d, want %d", i+1, got, want)
		}
	}
	if ran, err := scheduler.RunOnce(ctx); ran || err != nil {
		t.Fatalf("short batch did not restore the saved cadence: ran=%v error=%v", ran, err)
	}
}
