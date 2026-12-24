package profiles

import (
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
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

func TestDirectProfileFollowsRequester(t *testing.T) {
	for _, stage := range []string{"first", "repeat", "remove", "retry", "automatic retry"} {
		t.Run(stage, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			f := newInFlightGuardFixture(ctx, t)
			first := f.upload(ctx, t, "Direct profile", "direct-profile-request")
			pool := f.h.ApplicationPool()
			user := f.session.UserID
			idle := func() *mdmcommand.QueueCommand {
				t.Helper()
				reply, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
				if err != nil {
					t.Fatal(err)
				}
				return reply.Command
			}
			if stage != "first" {
				if c := idle(); c == nil || c.UUID != first.CommandUUID {
					t.Fatal("missing install")
				}
			}
			switch stage {
			case "remove":
				probe, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
				if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
					t.Fatalf("missing profile observation: %v", err)
				}
				raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID}}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: raw}); err != nil {
					t.Fatal(err)
				}
				if _, err := f.service.Remove(ctx, f.session, f.enrolment.String(), first.ProfileIdentifier, "remove-direct-profile"); err != nil {
					t.Fatal(err)
				}
			case "retry", "automatic retry":
				if _, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Error", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}); err != nil {
					t.Fatal(err)
				}
				if stage == "retry" {
					var action string
					if err := pool.QueryRow(ctx, `SELECT action_id::text FROM mdm_profile_command_ownership WHERE command_uuid=$1`, first.CommandUUID).Scan(&action); err != nil {
						t.Fatal(err)
					}
					other := seedProfileOwner(ctx, t, f.h)
					user = other.UserID
					if err := f.store.RetryDelivery(ctx, other, f.enrolment.String(), action, first.CommandUUID); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err := pool.Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=NULL WHERE assignment_id=$1`, first.AssignmentID); err != nil {
						t.Fatal(err)
					}
					if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL WHERE id=$1`, first.AssignmentID); err != nil {
						t.Fatal(err)
					}
				}
				if err := f.store.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.h.MigrationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, user); err != nil {
				t.Fatal(err)
			}
			if c := idle(); c != nil {
				t.Errorf("sent %s after requester left", c.RequestType)
			}
			var closed bool
			if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND q.closed_reason='requester-ended' AND c.requested_by_user_id=$2 AND c.request_type=$3)`, f.enrolment, user, map[bool]string{true: "RemoveProfile", false: "InstallProfile"}[stage == "remove"]).Scan(&closed); err != nil || !closed {
				t.Fatalf("closed=%t err=%v", closed, err)
			}
		})
	}
}
