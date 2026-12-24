package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestLayerOpaqueProfileCreatesFencedImperativeUnit(t *testing.T) {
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
	if _, err := authoring.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "profile", ProfileRaw: q4Profile()}, "layer-deliver-opaque"); err != nil {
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
	var owner, authority, route string
	var layerGeneration, unitGeneration int64
	var commandCount int
	err = h.ApplicationPool().QueryRow(ctx, `SELECT assignment.owner,receipt.authority,assignment.desired_route,assignment.layer_generation,unit.authority_generation,(SELECT count(*) FROM mdm_profile_command_ownership WHERE assignment_id=assignment.id) FROM mdm_profile_assignments assignment JOIN mdm_layer_units unit ON unit.profile_assignment_id=assignment.id JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id WHERE assignment.enrolment_id=$1`, e).Scan(&owner, &authority, &route, &layerGeneration, &unitGeneration, &commandCount)
	if err != nil {
		t.Fatal(err)
	}
	if owner != "layer" || authority != "layer_composition" || route != "imperative" || layerGeneration != 1 || unitGeneration != 1 || commandCount != 1 {
		t.Fatalf("unit owner=%s authority=%s route=%s generations=%d/%d commands=%d", owner, authority, route, layerGeneration, unitGeneration, commandCount)
	}
}
