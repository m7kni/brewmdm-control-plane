package layercompose

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestLayerCompileInvalidWithholdsGenerationUntilTargetSupportsProfile(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.new-extension", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "New extension", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.systempolicy.control", "PayloadVersion": 1, "PayloadIdentifier": "com.example.new-extension.payload", "PayloadUUID": uuid.NewString(), "EnableXProtectMalwareUpload": true}}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.ValidateForLayer(raw); err != nil {
		t.Fatalf("authoring fixture invalid: %v", err)
	}
	if _, err := v.Validate(raw, schema.Target{OS: "macOS", OSVersion: "15.0", Channel: "device", Enrollment: "device", Scope: "system"}); err != nil {
		t.Fatalf("fixture unavailable even at macOS 15: %v", err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	session := layerSession(t, h, "admin")
	created, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "new extension", ProfileRaw: raw}, "compile-invalid-layer")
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
	var status string
	var accepted, evaluated, dirty int64
	var assignments int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,accepted_generation,evaluated_seq,dirty_seq,(SELECT count(*) FROM mdm_profile_assignments WHERE enrolment_id=$1) FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &accepted, &evaluated, &dirty, &assignments); err != nil {
		t.Fatal(err)
	}
	if status != "rejected-compile-invalid" || accepted != 0 || evaluated != dirty || assignments != 0 {
		t.Fatalf("invalid profile delivery status=%s accepted=%d evaluated=%d dirty=%d assignments=%d", status, accepted, evaluated, dirty, assignments)
	}
	assertDelivery := func(state, reason string) {
		t.Helper()
		rows, err := a.ListProfiles(ctx, session, e.String())
		if err != nil || len(rows) != 1 || rows[0].LayerAssignmentID != created.AssignmentID.String() || rows[0].LayerRevision != created.Revision || rows[0].State != state || rows[0].RejectionReason != reason {
			t.Fatalf("enrolment deliveries = %+v, err=%v; want revision %d in %s with reason %q", rows, err, created.Revision, state, reason)
		}
	}
	assertDelivery("rejected", "profile-invalid-for-target")
	// A target fact change must dirty a withheld candidate even though there
	// was never a unit for the profile reconciler to discover.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0',updated_at=clock_timestamp() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT status,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&status, &accepted); err != nil {
		t.Fatal(err)
	}
	if status != "selected" || accepted != 1 {
		t.Fatalf("target fact change did not release compile rejection: status=%s accepted=%d", status, accepted)
	}
	assertDelivery("evaluation_selected", "")
}
