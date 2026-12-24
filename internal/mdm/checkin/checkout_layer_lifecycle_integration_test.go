package checkin

import (
	"testing"

	"github.com/google/uuid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

func TestSignedCheckOutStandingLayerReplay(t *testing.T) {
	for _, mode := range []string{"invalidate", "raw", "group", "left-group"} {
		t.Run(mode, func(t *testing.T) { checkSignedCheckOutStandingLayerReplay(t, mode) })
	}
}

func checkSignedCheckOutStandingLayerReplay(t *testing.T, mode string) {
	t.Helper()
	f := newPolicyFixture(t)
	old, _, enrolment := f.device(t, checkoutReplayChannel)
	service, profileStore, authoring, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	const identifier = "com.example.checkout-standing"
	raw := checkoutReplayProfile(t, identifier)
	group := uuid.New()
	var source uuid.UUID
	if mode == "group" || mode == "left-group" {
		publishReenrolmentGroup(t, f, owner, group, 1, []uuid.UUID{enrolment})
		if _, err := authoring.SetGroupPriority(f.ctx, owner, group, 20, "checkout-group-priority"); err != nil {
			t.Fatal(err)
		}
		assignment, err := authoring.Create(f.ctx, owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "Standing group", ProfileRaw: raw}, "checkout-group-assignment")
		if err != nil {
			t.Fatal(err)
		}
		source = assignment.AssignmentID
	} else {
		result, err := service.Upload(f.ctx, owner, enrolment.String(), raw, "checkout-raw-upload")
		if err != nil {
			t.Fatal(err)
		}
		// The upload uses the layer adapter. Its source claim exists before
		// composition gives it a delivery assignment.
		source, err = uuid.Parse(result.LayerAssignmentID)
		if err != nil || source == uuid.Nil {
			t.Fatalf("raw upload did not return a layer assignment ID: %v", err)
		}
	}
	if source == uuid.Nil {
		t.Fatal("group authoring did not return a layer assignment ID")
	}
	tick := func() {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		var settled bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT dirty_seq=evaluated_seq AND retry_after IS NULL FROM mdm_layer_device_state WHERE enrolment_id=$1`, enrolment).Scan(&settled); err != nil || !settled {
			t.Fatalf("layer worker did not settle: %v", err)
		}
	}
	tick()
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	oldCommand := checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged")
	var assignment, profile, before uuid.UUID
	var oldGeneration int64
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.id,a.effective_profile_id,a.generation,d.authentication_generation FROM mdm_profile_assignments a JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1 AND a.profile_identifier=$2 AND e.normalised_id=$3 AND e.device_channel_id=$3 AND e.enrolment_type='device' AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out AND e.token_update_tally>0 AND a.transition_state='effective'`, enrolment, identifier, checkoutReplayChannel).Scan(&assignment, &profile, &oldGeneration, &before); err != nil || before == uuid.Nil {
		t.Fatalf("previous installation did not become effective on the active signed enrolment: %v", err)
	}
	requireSignedStatus(f.ctx, t, old, signedCheckOut(checkoutReplayChannel), 200)
	_ = runSignedCheckin(f.ctx, old, signedCheckOut(checkoutReplayChannel)) // Duplicate must have no effect.
	var checked, desired, effective, standing bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT e.checked_out AND NOT e.enabled,a.desired_present AND a.desired_profile_id=$3,a.transition_state='effective' OR a.effective_profile_id IS NOT NULL OR a.effective_route IS NOT NULL,EXISTS(SELECT 1 FROM mdm_layer_assignments l JOIN mdm_layer_assignment_revisions r ON r.assignment_id=l.id AND r.revision=l.current_revision WHERE l.id=$4 AND r.state='claim') FROM mdm_enrolments e JOIN mdm_profile_assignments a ON a.enrolment_id=e.id WHERE e.id=$1 AND a.id=$2`, enrolment, assignment, profile, source).Scan(&checked, &desired, &effective, &standing); err != nil || !checked || !desired || !standing {
		t.Fatalf("confirmed CheckOut must retain the standing assignment: checked=%v desired=%v standing=%v err=%v", checked, desired, standing, err)
	}
	if mode == "invalidate" {
		if effective {
			t.Fatal("confirmed CheckOut retained stale effective profile delivery")
		}
		return
	}
	queued := func(want int) string {
		t.Helper()
		var count int
		var command string
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*),COALESCE(max(c.command_uuid),'') FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE o.assignment_id=$1 AND c.request_type='InstallProfile' AND q.state IN ('queued','in_flight')`, assignment).Scan(&count, &command); err != nil || count != want {
			t.Fatalf("standing %s profile: runnable installs=%d, want %d: %v", mode, count, want, err)
		}
		return command
	}
	refuseOldToken := func() {
		t.Helper()
		requireSignedStatus(f.ctx, t, old, raceToken(t, checkoutReplayChannel, "old-signer"), 400)
		var disabled bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT NOT enabled AND token_update_tally=0 FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&disabled); err != nil || !disabled {
			t.Fatalf("old signer activated the enrolment: %v", err)
		}
	}
	refuseOldToken()
	tick()
	queued(0)
	fresh, _ := issuedSignerTransport(t, f.h, f.server)
	requireSignedStatus(f.ctx, t, fresh, raceAuthenticate(checkoutReplayChannel), 200)
	requireSignedStatus(f.ctx, t, fresh, raceAuthenticate(checkoutReplayChannel), 200)
	tick()
	queued(0)
	refuseOldToken()
	queued(0)
	if mode == "left-group" {
		publishReenrolmentGroup(t, f, owner, group, 2, nil)
	}
	requireSignedStatus(f.ctx, t, fresh, raceToken(t, checkoutReplayChannel, "new-signer"), 200)
	requireReenrolmentInventory(t, f, enrolment)
	var current, after uuid.UUID
	var active bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT e.id,d.authentication_generation,e.enabled AND NOT e.checked_out FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.normalised_id=$1`, checkoutReplayChannel).Scan(&current, &after, &active); err != nil || current != enrolment || before == after || !active {
		t.Fatalf("fresh profile did not activate the same enrolment in a new generation: %v", err)
	}
	tick()
	if mode == "left-group" {
		queued(0)
		var state string
		var wantsProfile, removalQueued bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.transition_state,a.desired_present,
EXISTS(SELECT 1 FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id
 JOIN mdm_commands c ON c.id=q.command_id WHERE o.assignment_id=a.id AND c.request_type='RemoveProfile')
FROM mdm_profile_assignments a WHERE a.id=$1`, assignment).Scan(&state, &wantsProfile, &removalQueued); err != nil {
			t.Fatal(err)
		}
		if state != "absent" || wantsProfile || removalQueued {
			t.Fatalf("CheckOut already removed the departed group's profile: state=%s desired=%t removal queued=%t", state, wantsProfile, removalQueued)
		}
		return
	}
	replayCommand := queued(1)
	// A late old CheckOut and a duplicate fresh token cannot drop or duplicate work.
	_ = runSignedCheckin(f.ctx, old, signedCheckOut(checkoutReplayChannel))
	requireSignedStatus(f.ctx, t, fresh, raceToken(t, checkoutReplayChannel, "new-signer"), 200)
	tick()
	if queued(1) != replayCommand {
		t.Fatal("duplicate check-in replaced the queued replay")
	}
	newCommand := checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged")
	var restored bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT transition_state='effective' AND effective_profile_id=$2 AND generation>$3 FROM mdm_profile_assignments WHERE id=$1`, assignment, profile, oldGeneration).Scan(&restored); err != nil || !restored || newCommand == oldCommand {
		t.Fatalf("fresh command did not restore the exact standing profile: %v", err)
	}
}
