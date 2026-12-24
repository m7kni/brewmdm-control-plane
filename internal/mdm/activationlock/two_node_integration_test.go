package activationlock_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/activationlock"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesFetchABypassCodeOnceAndAlarmOnce(t *testing.T) {
	t.Parallel()
	f := newFixture(t, "ios")
	ctx := t.Context()
	now := time.Now().UTC()
	queued := func() int {
		t.Helper()
		return f.count(t, `SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$1`, f.enrolment)
	}
	sweep := func(at time.Time) func(context.Context, int, *pgxpool.Pool) (activationlock.SweepResult, error) {
		return func(ctx context.Context, _ int, pool *pgxpool.Pool) (activationlock.SweepResult, error) {
			return activationlock.Sweep(ctx, pool, at)
		}
	}
	before := queued()
	got := testdb.RaceTwoNodes(ctx, t, f.h, f.h.ApplicationPool(), "mdm_commands", sweep(now))
	if got[0].Requested+got[1].Requested != 1 || queued() != before+1 {
		t.Fatalf("fetches by each node = %+v, commands = %d, want one in all", got, queued()-before)
	}

	got = testdb.RaceTwoNodes(ctx, t, f.h, f.h.ApplicationPool(), "audit_events", sweep(now.Add(activationlock.RetrievalWindow+time.Hour)))
	alarms := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.activation-lock.bypass-code-missed'`)
	if got[0].Missed+got[1].Missed != 1 || alarms != 1 {
		t.Fatalf("alarms by each node = %+v, recorded = %d, want one in all", got, alarms)
	}
}
