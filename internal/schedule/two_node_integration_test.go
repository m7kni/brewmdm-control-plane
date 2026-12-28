package schedule

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesMaterialiseADueScheduleOnce(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	harness := startScheduleSchema(t)
	owner := seedScheduleSession(ctx, t, harness, "owner")
	endpointID := seedScheduleEndpoint(ctx, t, harness, owner.UserID)
	created := createPendingSchedule(ctx, t, newScheduleService(t, harness), owner, endpointID, "two-node-schedule")
	seedScheduleEndpointAuthority(ctx, t, harness, endpointID)
	seedScheduleEffectivePolicy(ctx, t, harness, owner.UserID, endpointID)
	forceScheduleDue(ctx, t, harness, created.ID)

	dispatchCtx := auth.NewDeliveryFixture(t)(ctx)
	worked := testdb.RaceTwoNodes(dispatchCtx, t, harness, harness.ApplicationPool(), "operations", func(ctx context.Context, _ int, pool *pgxpool.Pool) (bool, error) {
		service, err := NewService(pool, command.NewStore(pool), groups.NewService(pool, groups.Limits{
			PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
			NameUTF8Bytes: 128, DescriptionUTF8Bytes: 1024, MaximumTargets: 8,
		}), Limits{
			PageItems: 8, CursorUTF8Bytes: 1024, ResponseBytes: 4096,
			MaximumTargets: 8, MaximumLeadSeconds: 24 * 60 * 60, MaximumWindowSeconds: 8 * 60 * 60,
		}, audit.NewPostgresAppender())
		if err != nil {
			return false, err
		}
		return service.RunNextDue(ctx)
	})
	if worked[0] == worked[1] {
		t.Fatalf("nodes that materialised the schedule = %v, want one", worked)
	}
	assertScheduleOperationEffects(ctx, t, harness, created.ID, 1, 1)
}
