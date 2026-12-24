package pkgcatalogue_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesQueueAStandingInstallOnce(t *testing.T) {
	t.Parallel()
	f, _ := newHostedFixture(t)
	e := f.mac(t, 8191)
	assign(t, f, "enrolment", e, pkgcatalogue.PolicyFixed, f.first.ID)
	if _, err := inventory.NewService(f.h.ApplicationPool()).Enqueue(f.ctx, f.owner, e.String(), "InstalledApplicationList"); err != nil {
		t.Fatal(err)
	}
	f.answerStandingInventory(t, e, apps())
	worker, err := pkgcatalogue.NewAssignmentSweep(f.service)
	if err != nil {
		t.Fatal(err)
	}
	// One step a tick. The first opens the round, so the race is over the Mac.
	worker.SetPageSizeForTest(1)
	if err := worker.Tick(f.ctx); err != nil {
		t.Fatal(err)
	}
	testdb.RaceTwoNodes(f.ctx, t, f.h, f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (struct{}, error) {
		return struct{}{}, worker.OnNodeForTest(pool).Tick(ctx)
	})
	if got := f.deliveries(t, e); got != 1 {
		t.Fatalf("deliveries = %d, want one", got)
	}
}
