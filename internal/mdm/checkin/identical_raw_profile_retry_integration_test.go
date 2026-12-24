package checkin

import (
	"testing"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

func TestIdenticalRawProfileUploadRetriesParkedDelivery(t *testing.T) {
	f := newPolicyFixture(t)
	_, _, enrolment := f.device(t, checkoutReplayChannel)
	service, profileStore, _, worker := checkoutReplayServices(t, f)
	owner := reenrolmentOwner(t, f)
	const identifier = "com.example.identical-upload"
	raw := checkoutReplayProfile(t, identifier)
	upload := func(key string) {
		t.Helper()
		if _, err := service.Upload(f.ctx, owner, enrolment.String(), raw, key); err != nil {
			t.Fatal(err)
		}
	}
	tick := func() {
		t.Helper()
		if err := worker.Tick(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err := profileStore.Reconcile(f.ctx); err != nil {
			t.Fatal(err)
		}
	}
	upload("identical-original-upload")
	tick()
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), profileStore.ObserveCommandResult).WithProfilePollGuard(profileStore.GuardQueuedCommands)
	failedCommand := checkoutInstall(t, f, queue, enrolment, identifier, "Error")
	// Start at the end of the refusal budget, with an actual failed command
	// and refusal receipt supplied by the queue, not a synthetic issue row.
	if result, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_profile_route_actions a SET state='parked' FROM mdm_profile_command_ownership o WHERE o.action_id=a.id AND o.command_uuid=$1`, failedCommand); err != nil || result.RowsAffected() != 1 {
		t.Fatalf("park failed install: %v", err)
	}
	var issue string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT state FROM mdm_profile_delivery_issues WHERE failed_command_uuid=$1`, failedCommand).Scan(&issue); err != nil || issue != "parked" {
		t.Fatalf("expected a parked refusal before upload: state=%s err=%v", issue, err)
	}
	tick()
	upload("identical-retry-upload-key")
	upload("identical-retry-upload-key")
	tick()
	newCommand := checkoutInstall(t, f, queue, enrolment, identifier, "Acknowledged")
	if newCommand == failedCommand {
		t.Fatal("upload replayed the old command UUID")
	}
	upload("identical-effective-upload")
	tick()
	var effective bool
	var installs, retries int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT a.transition_state='effective',
(SELECT count(*) FROM mdm_profile_command_ownership o JOIN mdm_enrolment_queue q ON q.id=o.queue_id JOIN mdm_commands c ON c.id=q.command_id WHERE o.assignment_id=a.id AND c.request_type='InstallProfile'),
(SELECT count(*) FROM audit_events WHERE subject_id=a.id AND actor_user_id=$3 AND event_type='mdm.profile.delivery-retry-requested')
FROM mdm_profile_assignments a WHERE a.enrolment_id=$1 AND a.profile_identifier=$2`, enrolment, identifier, owner.UserID).Scan(&effective, &installs, &retries); err != nil || !effective || installs != 2 || retries != 1 {
		t.Fatalf("expected one audited retry and no new delivery for effective bytes: effective=%v installs=%d retries=%d err=%v", effective, installs, retries, err)
	}
}
