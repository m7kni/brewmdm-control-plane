package layercompose

import (
	"context"
	"github.com/google/uuid"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"testing"
)

func TestCohortLayerAuthoringUsesCallerTransaction(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	enrolment := layerEnrolment(t, h)
	session := layerSession(t, h, "operator")
	author := NewAuthoring(h.ApplicationPool(), nil, nil)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	created, err := author.CreateTx(ctx, tx, scope, session, AssignmentInput{SelectorKind: "device", EnrolmentID: enrolment, DisplayName: "Cohort layer", AbsentKeys: []string{"opaque/profile/com.example.cohort"}}, "cohort-transaction-create")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = author.ReviseTx(ctx, tx, scope, session, created.AssignmentID, RevisionInput{State: "retracted"}, "cohort-transaction-retract"); err != nil {
		t.Fatal(err)
	}
	var count int
	if err = tx.QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignment_revisions WHERE assignment_id=$1`, created.AssignmentID).Scan(&count); err != nil || count != 2 {
		t.Fatalf("provisional revisions=%d err=%v", count, err)
	}
	if err = tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_layer_assignments WHERE id=$1`, created.AssignmentID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rolled-back claim=%d err=%v", count, err)
	}
}
