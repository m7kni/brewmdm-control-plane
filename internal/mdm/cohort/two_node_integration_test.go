package cohort

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesMaterialiseAPublicationOnce(t *testing.T) {
	t.Parallel()
	service, h, owner, request, enrolment := publicationFixture(t)
	ctx := t.Context()
	_, item := acceptRegression(t, service, owner, request, "")
	testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_declaration_assignments", func(ctx context.Context, _ int, pool *pgxpool.Pool) (struct{}, error) {
		node, err := NewService(pool)
		if err != nil {
			return struct{}{}, err
		}
		// Long enough to wait out the gate instead of deferring the item.
		node.limits.LockTimeoutMilliseconds = uint64(time.Minute / time.Millisecond)
		node.WithMaterializer(Materializer{Declarations: declarative.NewPostgresEngine(pool, false)})
		return struct{}{}, node.MaterialisePending(ctx)
	})
	var state string
	var assignments int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT state,(SELECT count(*) FROM mdm_declaration_assignments WHERE enrolment_id=$2) FROM mdm_cohort_outbox WHERE id=$1`, item, enrolment).Scan(&state, &assignments); err != nil || state != "materialised" || assignments != 1 {
		t.Fatalf("state=%q assignments=%d err=%v, want one materialised assignment", state, assignments, err)
	}
}
