package destructive_test

import (
	"testing"

	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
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
			x.exec(t, `UPDATE users SET role='auditor' WHERE id=$1`, actor.UserID)
			if x.deliver(t, queue, id).Command != nil {
				t.Fatal("expected closed request")
			}
			x.exec(t, `UPDATE users SET role='admin' WHERE id=$1`, actor.UserID)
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
