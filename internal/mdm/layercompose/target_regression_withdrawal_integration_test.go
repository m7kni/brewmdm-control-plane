package layercompose

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerOSRegressionDoesNotStrandDeviceEvidencedWithdrawal(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": "com.example.regressed-extension", "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Regression", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.systempolicy.control", "PayloadVersion": 1, "PayloadIdentifier": "com.example.regressed-extension.payload", "PayloadUUID": uuid.NewString(), "EnableXProtectMalwareUpload": true}}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	author := NewAuthoring(h.ApplicationPool(), v, nil)
	session := layerSession(t, h, "admin")
	created, err := author.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "Regression", ProfileRaw: raw}, "os-regression-create")
	if err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), store, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var identifier, profileUUID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1)`, e).Scan(&identifier, &profileUUID); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	install, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || install.Command == nil || install.Command.RequestType != "InstallProfile" {
		t.Fatalf("install: %+v %v", install, err)
	}
	probe, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: install.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("install probe: %+v %v", probe, err)
	}
	present, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": profileUUID}}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: present}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='14.0',updated_at=clock_timestamp() WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, e); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var queuedInstalls int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallProfile' AND q.state='queued'`, e).Scan(&queuedInstalls); err != nil || queuedInstalls != 0 {
		t.Fatalf("unsupported new presence queued=%d err=%v", queuedInstalls, err)
	}
	if _, err := author.Revise(ctx, session, created.AssignmentID, RevisionInput{State: "retracted"}, "os-regression-retract"); err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var desired bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT desired_present FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&desired); err != nil || desired {
		t.Fatalf("desired absent=%t err=%v", !desired, err)
	}
	// The target no longer validates the installed bytes. Reconcile must still
	// recover the removal and ProfileList witness, not schedule new installation.
	removal, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || removal.Command == nil || removal.Command.RequestType != "RemoveProfile" {
		t.Fatalf("removal: %+v %v", removal, err)
	}
	// Simulate a committed native ACK with its observer temporarily unavailable.
	// Reconcile is responsible for recovering the missing ProfileList command.
	noObserver := mdmcommand.NewPostgresQueue(h.ApplicationPool(), nil).WithProfilePollGuard(store.GuardQueuedCommands)
	if _, err := noObserver.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: removal.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	witness, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || witness.Command == nil || witness.Command.RequestType != "ProfileList" {
		t.Fatalf("removal witness: %+v %v", witness, err)
	}
	absent, _ := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if _, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: witness.Command.UUID, Raw: absent}); err != nil {
		t.Fatal(err)
	}
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1`, e).Scan(&state); err != nil || state != "absent" {
		t.Fatalf("device-evidenced state=%s err=%v", state, err)
	}
}
