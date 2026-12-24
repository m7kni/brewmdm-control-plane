package layercompose

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTwoNodesComposeADeviceOnce(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := layerHarness(t)
	enrolment := layerEnrolment(t, h)
	operator := layerSession(t, h, "operator")
	if _, err := NewAuthoring(h.ApplicationPool(), nil, nil).Create(ctx, operator, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Absent", AbsentKeys: []string{"opaque/profile/com.example.absent"}}, "two-node-compose-key"); err != nil {
		t.Fatal(err)
	}

	testdb.RaceTwoNodes(ctx, t, h, h.ApplicationPool(), "mdm_layer_evaluations", func(ctx context.Context, _ int, pool *pgxpool.Pool) (int, error) {
		return NewWorker(pool, nil, nil).TickEvaluations(ctx)
	})
	var evaluations int
	var generation int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT accepted_generation,(SELECT count(*) FROM mdm_layer_evaluations WHERE enrolment_id=$1) FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&generation, &evaluations); err != nil {
		t.Fatal(err)
	}
	if evaluations != 1 || generation != 1 {
		t.Fatalf("evaluations=%d accepted generation=%d, want one of each", evaluations, generation)
	}
}
