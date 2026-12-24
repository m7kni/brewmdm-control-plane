package cohort

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// removeCohortOwnedAssignment removes a materialised row through the cohort's
// own primitive. A direct unassignment is refused for a cohort-owned row, so a
// test that needs that row gone (to stage an operator replacement at the same
// pair) must remove it the way the cohort does.
func removeCohortOwnedAssignment(ctx context.Context, t *testing.T, pool *pgxpool.Pool, engine *declarative.PostgresEngine, declaration, enrolment uuid.UUID) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.UnassignCohortTx(ctx, tx, scope, declaration, enrolment); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
