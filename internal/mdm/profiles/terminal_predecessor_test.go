package profiles

import (
	"context"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

func TestProfileFreshTransitionPreservesUnresolvedTerminalPredecessor(t *testing.T) {
	t.Parallel()
	for _, transition := range []string{"replacement after inconclusive observation", "removal after refused observation"} {
		t.Run(transition, func(t *testing.T) {
			ctx := context.Background()
			h := startProfileSchema(t)
			session := seedProfileOwner(ctx, t, h)
			enrolment := seedProfileDeliveryTarget(ctx, t, h)
			store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
			service, err := NewService(store, fixtureValidator(t))
			if err != nil {
				t.Fatal(err)
			}
			first, err := service.Upload(ctx, session, enrolment.String(), []byte(validProfileXML()), "terminal-predecessor-first")
			if err != nil {
				t.Fatal(err)
			}
			queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
			served, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || served.Command == nil || served.Command.UUID != first.CommandUUID {
				t.Fatalf("first poll=%#v err=%v", served, err)
			}
			second, err := service.Upload(ctx, session, enrolment.String(), []byte(strings.Replace(validProfileXML(), "Example profile", "Second profile", 1)), "terminal-predecessor-second")
			if err != nil {
				t.Fatal(err)
			}
			if second.CommandUUID != "" {
				t.Fatal("initial replacement bypassed in-flight predecessor")
			}
			probe, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("predecessor observation=%#v err=%v", probe, err)
			}
			observation := []byte(`<plist version="1.0"><dict/></plist>`)
			if strings.HasPrefix(transition, "removal") {
				// DDM ownership cannot clear an imperative predecessor that has no
				// declaration identity, even though the native result is terminal.
				observation, err = plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID, "Source": declarativeProfileSource}}})
				if err != nil {
					t.Fatal(err)
				}
			}
			reply, err := queue.ReportAndNext(ctx, enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: observation})
			if err != nil || reply.Command != nil {
				t.Fatalf("inconclusive/refused observation=%#v err=%v", reply, err)
			}
			var beforePredecessor string
			var inFlight, beforeCommands int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT blocking_predecessor_queue_id::text,(SELECT count(*) FROM mdm_enrolment_queue WHERE enrolment_id=$2 AND state='in_flight'),(SELECT count(*) FROM mdm_commands) FROM mdm_profile_assignments WHERE id=$1`, first.AssignmentID, enrolment).Scan(&beforePredecessor, &inFlight, &beforeCommands); err != nil {
				t.Fatal(err)
			}
			if inFlight != 0 {
				t.Fatalf("test must reach a terminal-only barrier, in_flight=%d", inFlight)
			}
			if strings.HasPrefix(transition, "replacement") {
				fresh, err := service.Upload(ctx, session, enrolment.String(), []byte(strings.Replace(validProfileXML(), "Example profile", "Third profile", 1)), "terminal-predecessor-third")
				if err != nil {
					t.Fatal(err)
				}
				if fresh.CommandUUID != "" {
					t.Error("fresh replacement queued work past unresolved terminal predecessor")
				}
			} else {
				fresh, err := service.Remove(ctx, session, enrolment.String(), first.ProfileIdentifier, "terminal-predecessor-remove")
				if err != nil {
					t.Fatal(err)
				}
				if fresh.CommandUUID != "" {
					t.Error("fresh removal queued work past unresolved terminal predecessor")
				}
			}
			var afterPredecessor *string
			var commands, currentActions int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT blocking_predecessor_queue_id::text,(SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id AND action.generation=assignment.generation) FROM mdm_profile_assignments assignment WHERE id=$1`, first.AssignmentID).Scan(&afterPredecessor, &commands, &currentActions); err != nil {
				t.Fatal(err)
			}
			if afterPredecessor == nil || *afterPredecessor != beforePredecessor {
				t.Error("fresh transition discarded the exact unresolved predecessor pointer")
			}
			if commands != beforeCommands || currentActions != 0 {
				t.Errorf("blocked generation created native work: commands=%d want=%d actions=%d", commands, beforeCommands, currentActions)
			}
			var retained bool
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_assignments assignment JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=assignment.blocking_predecessor_queue_id JOIN mdm_profiles profile ON profile.id=ownership.profile_id WHERE assignment.id=$1 AND profile.id=$2)`, first.AssignmentID, first.ProfileID).Scan(&retained); err != nil {
				t.Fatal(err)
			}
			if !retained {
				t.Error("terminal predecessor bytes no longer belong to the authority union")
			}
		})
	}
}
