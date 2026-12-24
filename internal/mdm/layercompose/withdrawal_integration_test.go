package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerRetractionStartsDeviceEvidenceFencedWithdrawal(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := NewAuthoring(h.ApplicationPool(), v, nil)
	created, err := authoring.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "profile", ProfileRaw: q4Profile()}, "layer-withdraw-create")
	if err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if _, err := authoring.Revise(ctx, session, created.AssignmentID, RevisionInput{State: "retracted"}, "layer-withdraw-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var present bool
	var state, authority string
	var generation, layerGeneration int64
	var commands int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT a.desired_present,a.transition_state,receipt.authority,a.generation,a.layer_generation,(SELECT count(*) FROM mdm_profile_command_ownership WHERE assignment_id=a.id) FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id WHERE a.enrolment_id=$1`, e).Scan(&present, &state, &authority, &generation, &layerGeneration, &commands)
	if err != nil {
		t.Fatal(err)
	}
	if present || state != "imperative_remove_pending" || authority != "layer_composition" || generation != 2 || layerGeneration != 2 || commands != 2 {
		t.Fatalf("withdrawal present=%t state=%s authority=%s generation=%d layer=%d commands=%d", present, state, authority, generation, layerGeneration, commands)
	}
}
