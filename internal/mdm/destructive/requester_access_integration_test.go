package destructive_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
)

func TestDestructiveDeliveryFollowsRequesterAccess(t *testing.T) {
	x := newHarness(t)
	queue := mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t))
	for _, kind := range []string{destructive.CommandDeviceLock, destructive.CommandEraseDevice} {
		t.Run(kind, func(t *testing.T) {
			actor := x.session(t, "admin")
			id, _ := x.enrol(t, iPhone)
			receipt, err := x.service.Enqueue(t.Context(), actor, id, request(kind, id), key())
			if err != nil {
				t.Fatal(err)
			}
			x.exec(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor.UserID)
			if x.deliver(t, queue, id).Command != nil {
				t.Fatal("expected closed request")
			}
			x.exec(t, `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, actor.UserID)
			if x.deliver(t, queue, id).Command != nil {
				t.Fatal("restored access reopened command")
			}
			var closed bool
			if err := x.app.QueryRow(t.Context(), `SELECT q.state='cancelled' AND q.closed_reason='requester-ended' AND q.attempts=0
 AND EXISTS(SELECT FROM audit_events WHERE event_type='operation.target.terminal' AND data->>'operationId'=q.id::text AND subject_id=q.enrolment_id)
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, receipt.CommandUUID.String()).Scan(&closed); err != nil || !closed {
				t.Fatalf("closure and audit = %t, %v", closed, err)
			}
		})
	}
}

func TestRestartRetryFollowsRequesterAccess(t *testing.T) {
	x := newHarness(t)
	actor := x.session(t, "admin")
	id, _ := x.enrol(t, mac)
	queue := mdmcommand.NewPostgresQueue(x.app)
	receipt, err := remoteops.NewService(x.app, audit.NewPostgresAppender()).Enqueue(t.Context(), actor, id, remoteops.Request{Command: "RestartDevice"}, key())
	if err != nil {
		t.Fatal(err)
	}
	sent := x.deliver(t, queue, id)
	if sent.Command == nil || sent.Command.UUID != receipt.CommandUUID.String() {
		t.Fatal("restart not delivered")
	}
	x.exec(t, `UPDATE access_assignments SET role='auditor' WHERE user_id=$1`, actor.UserID)
	if _, err := queue.ReportAndNext(t.Context(), id, mdmcommand.Result{CommandUUID: sent.Command.UUID, Status: "NotNow"}); err != nil {
		t.Fatal(err)
	}
	if x.deliver(t, queue, id).Command != nil {
		t.Fatal("restart retried")
	}
	var closed bool
	if err := x.app.QueryRow(t.Context(), `SELECT q.state='cancelled' AND q.closed_reason='requester-ended' AND q.attempts=1
 FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.command_uuid=$1`, sent.Command.UUID).Scan(&closed); err != nil || !closed {
		t.Fatalf("retry closure = %t, %v", closed, err)
	}
}
