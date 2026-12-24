package profiles

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

func TestCancelledDeferredProfilePredecessorRequiresObservation(t *testing.T) {
	t.Parallel()
	for _, transition := range []struct{ name, requestType string }{
		{"replacement", "InstallProfile"}, {"removal", "RemoveProfile"},
	} {
		t.Run(transition.name, func(t *testing.T) {
			ctx := t.Context()
			f := newInFlightGuardFixture(ctx, t)
			first := f.upload(ctx, t, "First profile", "cancel-predecessor-first")
			served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || served.Command == nil || served.Command.UUID != first.CommandUUID {
				t.Fatalf("first poll did not offer predecessor: err=%v", err)
			}
			if transition.name == "replacement" {
				if next := f.upload(ctx, t, "Second profile", "cancel-predecessor-second"); next.CommandUUID != "" {
					t.Fatal("replacement bypassed the in-flight predecessor")
				}
			} else {
				removed, err := f.service.Remove(ctx, f.session, f.enrolment.String(), first.ProfileIdentifier, "cancel-predecessor-remove")
				if err != nil || removed.CommandUUID != "" {
					t.Fatalf("removal did not wait for the in-flight predecessor: err=%v", err)
				}
			}
			deferred, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "NotNow", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil || !deferred.EndSession {
				t.Fatalf("predecessor did not defer: err=%v", err)
			}
			pool := f.h.ApplicationPool()
			cancel := mdmcommand.NewCancellation(pool, audit.NewPostgresAppender())
			if count, err := cancel.Cancel(ctx, f.session, f.enrolment, uuid.MustParse(first.CommandUUID)); err != nil || count != 1 {
				t.Fatalf("withdraw deferred predecessor: count=%d err=%v", count, err)
			}
			if err := f.store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			var blockedByPredecessor, installed bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership
WHERE ownership.queue_id=a.blocking_predecessor_queue_id AND ownership.command_uuid=$2),a.effective_profile_id IS NOT NULL
FROM mdm_profile_assignments a WHERE a.id=$1`, first.AssignmentID, first.CommandUUID).Scan(&blockedByPredecessor, &installed); err != nil {
				t.Fatal(err)
			}
			if !blockedByPredecessor || installed {
				t.Fatalf("cancellation alone changed assignment evidence: held=%t installed=%t", blockedByPredecessor, installed)
			}
			probe, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("cancelled predecessor did not yield ProfileList before %s: err=%v", transition.name, err)
			}
			observation, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
			if err != nil {
				t.Fatal(err)
			}
			next, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: observation})
			if err != nil || next.Command == nil || next.Command.UUID == first.CommandUUID || next.Command.RequestType != transition.requestType {
				t.Fatalf("observed absence did not release %s: err=%v", transition.name, err)
			}
			if f.predecessorBlocked(ctx, t, first.AssignmentID) {
				t.Fatal("qualified observation left the predecessor barrier in place")
			}
			if state, _ := f.queueState(ctx, t, first.CommandUUID); state != "cancelled" {
				t.Fatalf("observing absence changed the cancelled row to %q", state)
			}
		})
	}
}
