package layercompose

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestLayerRetractedSecondSourceCannotReleaseAfterFirstAckInSamePoll(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), v, nil)
	session := layerSession(t, h, "admin")
	if _, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "first", ProfileRaw: q4Profile()}, "poll-fence-first-source"); err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), store, nil)
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	first, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Idle"})
	if err != nil || first.Command == nil || first.Command.RequestType != "InstallProfile" {
		t.Fatalf("first command: %+v %v", first, err)
	}
	second, err := a.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "second", ProfileRaw: layerOpaqueProfile(t)}, "poll-fence-second-source")
	if err != nil {
		t.Fatal(err)
	}
	if err := worker.Tick(ctx); err != nil {
		t.Fatal(err)
	}
	var secondAssignment string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier='com.example.legacy'`, e).Scan(&secondAssignment); err != nil {
		t.Fatal(err)
	}
	var queued int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_profile_command_ownership own ON own.queue_id=q.id JOIN mdm_commands c ON c.id=q.command_id WHERE own.assignment_id=$1 AND q.state='queued' AND c.request_type='InstallProfile'`, secondAssignment).Scan(&queued); err != nil || queued != 1 {
		t.Fatalf("second present command not queued: %d %v", queued, err)
	}
	if _, err := a.Revise(ctx, session, second.AssignmentID, RevisionInput{State: "retracted"}, "poll-fence-retract-second"); err != nil {
		t.Fatal(err)
	}
	// The ACK is processed and the next command selected in the same native poll.
	probe, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.Command.UUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("first source witness blocked: %+v %v", probe, err)
	}
	var firstIdentifier, firstUUID string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_identifier,profile_uuid::text FROM mdm_profiles WHERE id=(SELECT profile_id FROM mdm_layer_units WHERE enrolment_id=$1 AND compile_unit='pppc')`, e).Scan(&firstIdentifier, &firstUUID); err != nil {
		t.Fatal(err)
	}
	present, _ := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": firstIdentifier, "PayloadUUID": firstUUID}}})
	next, err := queue.ReportAndNext(ctx, e, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: present})
	if err != nil || next.Command != nil {
		t.Fatalf("stale source install escaped ACK-to-next poll: %+v %v", next, err)
	}
	var parked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_profile_command_ownership own ON own.queue_id=q.id WHERE own.assignment_id=$1 AND q.state='parked'`, secondAssignment).Scan(&parked); err != nil || parked != 1 {
		t.Fatalf("stale source not parked: %d %v", parked, err)
	}
	var state string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT transition_state FROM mdm_profile_assignments WHERE enrolment_id=$1 AND profile_identifier=$2`, e, firstIdentifier).Scan(&state); err != nil || state != "effective" {
		t.Fatalf("first device witness lost: %s %v", state, err)
	}
}
