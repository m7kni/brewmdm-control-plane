package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerWithdrawalContinuesWhenNewProfileRouteIsNonPersistable(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='14.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	created, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "privacy", ProfileRaw: q4Profile()}, "route-invalid-withdraw-create")
	if err != nil {
		t.Fatal(err)
	}
	ready := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	worker := NewWorker(h.ApplicationPool(), ready, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	// Establish device-produced installation before the host becomes unavailable.
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), ready.ObserveCommandResult).WithProfilePollGuard(ready.GuardQueuedCommands)
	install, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || install.Command == nil || install.Command.RequestType != "InstallProfile" {
		t.Fatalf("install: %+v %v", install, err)
	}
	probe, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: install.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("install probe: %+v %v", probe, err)
	}
	var identifier, profileUUID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&identifier, &profileUUID); err != nil {
		t.Fatal(err)
	}
	presentReport, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: presentReport}); err != nil {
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
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender(), profiles.RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: false, ProfileOrigin: "https://mdm-assets.brewmdm.uk"})
	worker = NewWorker(h.ApplicationPool(), delivery, nil)
	if _, err := a.Revise(ctx, session, created.AssignmentID, RevisionInput{State: "retracted"}, "route-invalid-withdraw-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var accepted int64
	var status string
	var present bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT head.accepted_generation,head.status,assignment.desired_present FROM mdm_layer_device_state head JOIN mdm_profile_assignments assignment ON assignment.enrolment_id=head.enrolment_id WHERE head.enrolment_id=$1`, e).Scan(&accepted, &status, &present); err != nil {
		t.Fatal(err)
	}
	if accepted != 2 || status != "selected" || present {
		t.Fatalf("route outage blocked withdrawal: generation=%d status=%s present=%t", accepted, status, present)
	}
	queue = mdmcommand.NewPostgresQueue(h.ApplicationPool(), delivery.ObserveCommandResult).WithProfilePollGuard(delivery.GuardQueuedCommands)
	removal, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || removal.Command == nil || removal.Command.RequestType != "RemoveProfile" {
		t.Fatalf("host unavailable removal: %+v %v", removal, err)
	}
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: removal.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	if err := delivery.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	witness, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || witness.Command == nil || witness.Command.RequestType != "ProfileList" {
		t.Fatalf("host unavailable witness: %+v %v", witness, err)
	}
	absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: witness.Command.UUID, Raw: absent}); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&state); err != nil || state != "absent" {
		t.Fatalf("host unavailable device-evidenced state=%s err=%v", state, err)
	}
}
