package layercompose

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerInvalidRouteDisclosesUnrelatedPPPCRevocationAndCause(t *testing.T) {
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
	author := NewAuthoring(h.ApplicationPool(), v, nil)
	first, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "Grant", ProfileRaw: q4Profile()}, "invalid-route-grant")
	if err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: false, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0',updated_at=clock_timestamp() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, e, []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)); err != nil {
		t.Fatal(err)
	}
	layerCapabilityReport(ctx, t, h, e)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := author.Revise(ctx, session, first.AssignmentID, RevisionInput{State: "retracted"}, "invalid-route-retract"); err != nil {
		t.Fatal(err)
	}
	opaque, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.new-profile", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Other", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.loginwindow", "PayloadVersion": 1, "PayloadIdentifier": "com.example.new-profile.payload", "PayloadUUID": uuid.NewString(), "SHOWFULLNAME": true}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "Other", ProfileRaw: opaque}, "invalid-route-new"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var accepted int64
	var changes, causes []byte
	var present bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.status,head.accepted_generation,ev.withheld_changes,ev.causing_revisions,a.desired_present FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id JOIN mdm_profile_assignments a ON a.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&status, &accepted, &changes, &causes, &present); err != nil {
		t.Fatal(err)
	}
	if status != "rejected-invalid-route" || accepted != 1 || !present || !containsRevocation(changes) || string(causes) == "[]" {
		t.Fatalf("status=%s accepted=%d present=%t withheld=%s causes=%s", status, accepted, present, changes, causes)
	}
	var before []WithheldChange
	if err := json.Unmarshal(changes, &before); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) VALUES('route',$1)`, e); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT ev.withheld_changes FROM mdm_layer_device_state head JOIN mdm_layer_evaluations ev ON ev.id=head.latest_evaluation_id WHERE head.enrolment_id=$1`, e).Scan(&changes); err != nil {
		t.Fatal(err)
	}
	var after []WithheldChange
	if err := json.Unmarshal(changes, &after); err != nil {
		t.Fatal(err)
	}
	for _, old := range before {
		if old.Kind != "revocation" {
			continue
		}
		found := false
		for _, item := range after {
			if item.Key == old.Key && item.Kind == old.Kind && item.WithheldSince.Equal(old.WithheldSince) {
				found = true
			}
		}
		if !found {
			t.Fatalf("revocation age reset: before=%+v after=%+v", before, after)
		}
	}
}
