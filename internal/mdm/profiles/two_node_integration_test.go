package profiles

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesQueueAReplacementProfileOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	run := startAbsentPredecessor(ctx, t)
	// Without the installation right the poll cannot queue the replacement, so
	// it is left for the reconciler.
	run.setRights(ctx, t, inspectionOnlyRights)
	if command := run.reportAbsent(ctx, t); command != nil {
		t.Fatalf("install issued without the installation right: %#v", command)
	}
	run.setRights(ctx, t, 8191)

	testdb.RaceTwoNodes(ctx, t, run.f.h, run.f.h.ApplicationPool(), "mdm_commands", func(ctx context.Context, _ int, pool *pgxpool.Pool) (struct{}, error) {
		return struct{}{}, NewPostgresStore(pool, audit.NewPostgresAppender()).Reconcile(ctx)
	})
	if count := run.replacementInstalls(ctx, t); count != 1 {
		t.Fatalf("replacement queued %d times, want once", count)
	}
}
