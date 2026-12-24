package layercompose

import (
	"context"
	"crypto/sha256"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
	"testing"
)

func TestLayerAmbiguousPPPCMappingDisclosesUnrelatedOpaqueRevocation(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	s := layerSession(t, h, "admin")
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	initial, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.initial-grant", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Initial", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.initial-grant.payload", "PayloadUUID": uuid.NewString(), "SHOWFULLNAME": true}}})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := a.Create(ctx, s, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "Initial", ProfileRaw: initial}, "ambiguous-initial-grant")
	if err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Revise(ctx, s, grant.AssignmentID, RevisionInput{State: "retracted"}, "ambiguous-retract-grant"); err != nil {
		t.Fatal(err)
	}
	opaque, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ambiguous", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Opaque", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.ambiguous.payload", "PayloadUUID": uuid.NewString(), "SHOWFULLNAME": true}}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := a.Create(ctx, s, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "Opaque", ProfileRaw: opaque}, "ambiguous-opaque-create")
	if err != nil {
		t.Fatal(err)
	}
	broken := []byte("historical malformed profile bytes")
	digest := sha256.Sum256(broken)
	if _, err := h.AdminPool().Exec(ctx, `UPDATE mdm_profiles SET raw_profile=$2,raw_sha256=$3,payload_types=ARRAY['com.apple.TCC.configuration-profile-policy'] WHERE id=(SELECT profile_id FROM mdm_layer_assignment_revisions WHERE assignment_id=$1 AND revision=1)`, other.AssignmentID, broken, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var accepted int64
	var changes, causes []byte
	var present bool
	var cited int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,ev.withheld_changes,ev.causing_revisions,unit.desired_present,(SELECT count(*) FROM mdm_layer_enrolment_citations WHERE enrolment_id=$1 AND cited_kind='assignment') FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id JOIN mdm_profile_assignments unit ON unit.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &accepted, &changes, &causes, &present, &cited); err != nil {
		t.Fatal(err)
	}
	if status != "rejected-ambiguous-mapping" || accepted != 1 || !present || !containsRevocation(changes) || string(causes) == "[]" || cited != 2 {
		t.Fatalf("ambiguous status=%s accepted=%d present=%t withheld=%s causes=%s citations=%d", status, accepted, present, changes, causes, cited)
	}
	var removals int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='RemoveProfile'`).Scan(&removals); err != nil || removals != 0 {
		t.Fatalf("false applied revocation commands=%d err=%v", removals, err)
	}
}
