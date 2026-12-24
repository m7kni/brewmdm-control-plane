package layercompose

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerContributorChangeIdenticalBytesRebindsWithoutCommand(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := NewAuthoring(h.ApplicationPool(), validator, nil)
	created, err := authoring.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "profile", ProfileRaw: q4Profile()}, "layer-rebind-create")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var unitID uuid.UUID
	var profileGeneration, authorityGeneration int64
	var commands, receipts int
	query := func() {
		t.Helper()
		err := h.ApplicationPool().QueryRow(ctx, `SELECT unit.profile_assignment_id,assignment.generation,unit.authority_generation,(SELECT count(*) FROM mdm_profile_command_ownership WHERE assignment_id=assignment.id),(SELECT count(*) FROM mdm_profile_intent_receipts WHERE assignment_id=assignment.id) FROM mdm_layer_units unit JOIN mdm_profile_assignments assignment ON assignment.id=unit.profile_assignment_id WHERE unit.enrolment_id=$1`, e).Scan(&unitID, &profileGeneration, &authorityGeneration, &commands, &receipts)
		if err != nil {
			t.Fatal(err)
		}
	}
	query()
	if profileGeneration != 1 || authorityGeneration != 1 || commands != 1 || receipts != 1 {
		t.Fatalf("initial generation %d authority %d commands %d receipts %d", profileGeneration, authorityGeneration, commands, receipts)
	}
	if _, err := authoring.Revise(ctx, session, created.AssignmentID, RevisionInput{State: "claim", ProfileRaw: q4Profile()}, "layer-rebind-revise"); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := worker.profiles.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, unitID)
	if err != nil {
		t.Fatal(err)
	}
	if valid {
		t.Fatal("stale layer authority survived source revision change")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	query()
	if profileGeneration != 1 || authorityGeneration != 2 || commands != 1 || receipts != 2 {
		t.Fatalf("identical bytes generated command: generation %d authority %d commands %d receipts %d", profileGeneration, authorityGeneration, commands, receipts)
	}
}
