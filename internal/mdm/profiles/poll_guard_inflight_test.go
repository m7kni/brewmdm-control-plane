package profiles

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type inFlightGuardFixture struct {
	h         *testdb.Harness
	session   auth.Session
	enrolment uuid.UUID
	service   *Service
	store     *PostgresStore
	queue     *mdmcommand.PostgresQueue
}

func newInFlightGuardFixture(ctx context.Context, t *testing.T) inFlightGuardFixture {
	t.Helper()
	h := startProfileSchema(t)
	session := seedProfileOwner(ctx, t, h)
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	store := NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool(), store.ObserveCommandResult).WithProfilePollGuard(store.GuardQueuedCommands)
	return inFlightGuardFixture{h: h, session: session, enrolment: enrolment, service: service, store: store, queue: queue}
}

func (f inFlightGuardFixture) upload(ctx context.Context, t *testing.T, name, key string) Delivery {
	t.Helper()
	result, err := f.service.Upload(ctx, f.session, f.enrolment.String(), []byte(strings.Replace(validProfileXML(), "Example profile", name, 1)), key)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func (f inFlightGuardFixture) queueState(ctx context.Context, t *testing.T, commandUUID string) (string, string) {
	t.Helper()
	var state, reason string
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT queue.state,COALESCE(queue.park_reason,'') FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id WHERE command.command_uuid=$1`, commandUUID).Scan(&state, &reason); err != nil {
		t.Fatal(err)
	}
	return state, reason
}

func TestIdlePollParksSupersededInFlightProfileCommand(t *testing.T) {
	t.Parallel()
	// An Idle poll cannot say whether the lost command reached the device, so
	// both truths must end with the replacement delivered.
	for name, deviceHoldsFirst := range map[string]bool{"command never reached the device": false, "command ran and its response was lost": true} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newInFlightGuardFixture(ctx, t)
			first := f.upload(ctx, t, "First profile", "inflight-guard-first")
			served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || served.Command == nil || served.Command.UUID != first.CommandUUID {
				t.Fatalf("first poll=%#v err=%v", served, err)
			}
			if second := f.upload(ctx, t, "Second profile", "inflight-guard-second"); second.CommandUUID != "" {
				t.Fatal("replacement bypassed the in-flight predecessor")
			}
			probe, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil {
				t.Fatalf("idle poll over a superseded in-flight command: %v", err)
			}
			if state, reason := f.queueState(ctx, t, first.CommandUUID); state != "parked" || reason != "profile_generation_superseded" {
				t.Fatalf("superseded row state=%q reason=%q", state, reason)
			}
			// Parking makes no claim about delivery: the device's real profile
			// list must be observed before the replacement can be released.
			if probe.Command == nil || probe.Command.UUID == first.CommandUUID || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("idle reply must be the predecessor observation, got %#v", probe.Command)
			}
			// A late answer for the parked row changes nothing and is not re-served.
			late, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: first.CommandUUID, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil {
				t.Fatalf("late answer: %v", err)
			}
			if state, reason := f.queueState(ctx, t, first.CommandUUID); state != "parked" || reason != "profile_generation_superseded" {
				t.Fatalf("late answer moved parked row to state=%q reason=%q", state, reason)
			}
			if late.Command == nil || late.Command.UUID != probe.Command.UUID {
				t.Fatalf("reply after late answer=%#v", late.Command)
			}
			installed := []any{}
			if deviceHoldsFirst {
				installed = append(installed, map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID})
			}
			observation, err := plist.Marshal(map[string]any{"ProfileList": installed})
			if err != nil {
				t.Fatal(err)
			}
			next, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: observation})
			if err != nil {
				t.Fatalf("observation result: %v", err)
			}
			if deviceHoldsFirst {
				if next.Command == nil || next.Command.UUID == first.CommandUUID || next.Command.RequestType != "InstallProfile" {
					t.Fatalf("replacement was not released after observation: %#v", next.Command)
				}
				return
			}
			// Observed absence clears the barrier and releases the replacement.
			if next.Command == nil || next.Command.RequestType != "InstallProfile" {
				t.Fatalf("replacement was not released after observed absence: %#v", next.Command)
			}
			var blocked bool
			if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT blocking_predecessor_queue_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$1`, first.AssignmentID).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				t.Fatal("observed absence left the predecessor barrier in place")
			}
			if next.Command != nil && next.Command.UUID == first.CommandUUID {
				t.Fatal("superseded command was served again")
			}
			if after, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"}); err != nil || (after.Command != nil && after.Command.UUID == first.CommandUUID) {
				t.Fatalf("poll after observed absence=%#v err=%v", after.Command, err)
			}
		})
	}
}

func TestIdlePollKeepsValidInFlightProfileCommand(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newInFlightGuardFixture(ctx, t)
	first := f.upload(ctx, t, "First profile", "inflight-valid-first")
	for poll := range 2 {
		served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
		if err != nil || served.Command == nil || served.Command.UUID != first.CommandUUID {
			t.Fatalf("poll %d=%#v err=%v", poll, served, err)
		}
		if state, reason := f.queueState(ctx, t, first.CommandUUID); state != "in_flight" || reason != "" {
			t.Fatalf("poll %d left a live command state=%q reason=%q", poll, state, reason)
		}
	}
}

// invalidateAction leaves the generation alone, so nothing supersedes the row:
// it is invalid for another reason, as when authority or the route is lost.
func (f inFlightGuardFixture) invalidateAction(ctx context.Context, t *testing.T, commandUUID string) {
	t.Helper()
	tag, err := f.h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_route_actions action SET state='acknowledged' FROM mdm_profile_command_ownership ownership JOIN mdm_commands command ON command.command_uuid=$1 JOIN mdm_enrolment_queue queue ON queue.command_id=command.id WHERE ownership.queue_id=queue.id AND action.id=ownership.action_id`, commandUUID)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("invalidate action rows=%d err=%v", tag.RowsAffected(), err)
	}
}

func (f inFlightGuardFixture) predecessorBlocked(ctx context.Context, t *testing.T, assignment string) bool {
	t.Helper()
	var blocked bool
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT blocking_predecessor_queue_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&blocked); err != nil {
		t.Fatal(err)
	}
	return blocked
}

func TestIdlePollParksInvalidatedInFlightProfileCommand(t *testing.T) {
	t.Parallel()
	// An Idle poll cannot say whether the lost command reached the device, so
	// the queue must move on and both truths must be settled by a real read.
	for name, deviceHoldsFirst := range map[string]bool{"command never reached the device": false, "command ran and its response was lost": true} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newInFlightGuardFixture(ctx, t)
			first := f.upload(ctx, t, "First profile", "inflight-invalid-first")
			served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil || served.Command == nil || served.Command.UUID != first.CommandUUID {
				t.Fatalf("first poll=%#v err=%v", served, err)
			}
			ordinary := uuid.NewString()
			if err := f.queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: f.enrolment, UUID: ordinary, RequestType: "CertificateList", Raw: []byte("ordinary-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			f.invalidateAction(ctx, t, first.CommandUUID)

			reply, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
			if err != nil {
				t.Fatalf("idle poll over an invalidated in-flight command: %v", err)
			}
			if state, reason := f.queueState(ctx, t, first.CommandUUID); state != "parked" || reason != "profile_command_invalidated" {
				t.Fatalf("invalidated row state=%q reason=%q", state, reason)
			}
			if reply.Command == nil || reply.Command.UUID != ordinary {
				t.Fatalf("queue did not move on to the ordinary command: %#v", reply.Command)
			}
			if !f.predecessorBlocked(ctx, t, first.AssignmentID) {
				t.Fatal("parking dropped the device-effect barrier before the device was read")
			}

			probe, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: ordinary, Raw: []byte(`<plist version="1.0"><dict/></plist>`)})
			if err != nil {
				t.Fatalf("ordinary result: %v", err)
			}
			if probe.Command == nil || probe.Command.UUID == first.CommandUUID || probe.Command.RequestType != "ProfileList" {
				t.Fatalf("reply must be the device observation, got %#v", probe.Command)
			}
			installed := []any{}
			if deviceHoldsFirst {
				installed = append(installed, map[string]any{"PayloadIdentifier": first.ProfileIdentifier, "PayloadUUID": first.ProfileUUID})
			}
			observation, err := plist.Marshal(map[string]any{"ProfileList": installed})
			if err != nil {
				t.Fatal(err)
			}
			next, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: probe.Command.UUID, Raw: observation})
			if err != nil {
				t.Fatalf("observation result: %v", err)
			}
			if next.Command != nil && next.Command.UUID == first.CommandUUID {
				t.Fatal("invalidated command was served again")
			}
			if f.predecessorBlocked(ctx, t, first.AssignmentID) {
				t.Fatal("the observation did not clear the barrier")
			}
			if state, reason := f.queueState(ctx, t, first.CommandUUID); state != "parked" || reason != "profile_command_invalidated" {
				t.Fatalf("row after observation state=%q reason=%q", state, reason)
			}
		})
	}
}

func TestOtherCommandResultRefusedWithInvalidatedInFlightProfileCommand(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newInFlightGuardFixture(ctx, t)
	ordinary := uuid.NewString()
	if err := f.queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: f.enrolment, UUID: ordinary, RequestType: "CertificateList", Raw: []byte("ordinary-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	first := f.upload(ctx, t, "First profile", "inflight-invalid-other")
	served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || served.Command == nil || served.Command.UUID != ordinary {
		t.Fatalf("first poll=%#v err=%v", served, err)
	}
	answer := mdmcommand.Result{Status: "Acknowledged", CommandUUID: ordinary, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}
	carried, err := f.queue.ReportAndNext(ctx, f.enrolment, answer)
	if err != nil || carried.Command == nil || carried.Command.UUID != first.CommandUUID {
		t.Fatalf("acknowledgement reply=%#v err=%v", carried, err)
	}
	f.invalidateAction(ctx, t, first.CommandUUID)
	if _, err := f.queue.ReportAndNext(ctx, f.enrolment, answer); !errors.Is(err, mdmcommand.ErrInvalidCommand) {
		t.Fatalf("result for another command: %v", err)
	}
	if state, _ := f.queueState(ctx, t, first.CommandUUID); state != "in_flight" {
		t.Fatalf("refused request changed the row to %q", state)
	}
}

func TestOtherCommandResultRefusedWithSupersededInFlightProfileCommand(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newInFlightGuardFixture(ctx, t)
	ordinary := uuid.NewString()
	if err := f.queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: f.enrolment, UUID: ordinary, RequestType: "CertificateList", Raw: []byte("ordinary-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	first := f.upload(ctx, t, "First profile", "inflight-other-first")
	served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || served.Command == nil || served.Command.UUID != ordinary {
		t.Fatalf("first poll=%#v err=%v", served, err)
	}
	answer := mdmcommand.Result{Status: "Acknowledged", CommandUUID: ordinary, Raw: []byte(`<plist version="1.0"><dict/></plist>`)}
	carried, err := f.queue.ReportAndNext(ctx, f.enrolment, answer)
	if err != nil || carried.Command == nil || carried.Command.UUID != first.CommandUUID {
		t.Fatalf("acknowledgement reply=%#v err=%v", carried, err)
	}
	f.upload(ctx, t, "Second profile", "inflight-other-second")
	if _, err := f.queue.ReportAndNext(ctx, f.enrolment, answer); !errors.Is(err, mdmcommand.ErrInvalidCommand) {
		t.Fatalf("result for another command: %v", err)
	}
	if state, _ := f.queueState(ctx, t, first.CommandUUID); state != "in_flight" {
		t.Fatalf("refused request changed the row to %q", state)
	}
}
