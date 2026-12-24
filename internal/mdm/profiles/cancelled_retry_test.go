package profiles

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

func TestCancelledProfileRetryIsNotRequeued(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newInFlightGuardFixture(ctx, t)
	first := f.upload(ctx, t, "Refused profile", "cancelled-profile-retry")
	offer, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || offer.Command == nil || offer.Command.UUID != first.CommandUUID {
		t.Fatalf("original install was not offered: %#v, %v", offer, err)
	}
	if _, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Error", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	reconcileWithoutBackoff := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=NULL WHERE assignment_id=$1`, first.AssignmentID); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL WHERE id=$1`, first.AssignmentID); err != nil {
			t.Fatal(err)
		}
		if err := f.store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	reconcileWithoutBackoff()
	var retry uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT o.command_uuid::uuid FROM mdm_profile_command_ownership o
JOIN mdm_enrolment_queue q ON q.id=o.queue_id WHERE o.assignment_id=$1 AND q.state='queued'`, first.AssignmentID).Scan(&retry); err != nil {
		t.Fatalf("no queued replacement for the refusal: %v", err)
	}
	cancel := mdmcommand.NewCancellation(pool, audit.NewPostgresAppender())
	if count, err := cancel.Cancel(ctx, f.session, f.enrolment, retry); err != nil || count != 1 {
		t.Fatalf("cancel queued retry: count=%d err=%v", count, err)
	}

	reconcileWithoutBackoff()
	offer, err = f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || offer.Command != nil {
		t.Fatalf("cancelled retry produced another command: %#v, %v", offer, err)
	}
	if state, _ := f.queueState(ctx, t, retry.String()); state != "cancelled" {
		t.Fatalf("cancelled command state = %q", state)
	}
}
