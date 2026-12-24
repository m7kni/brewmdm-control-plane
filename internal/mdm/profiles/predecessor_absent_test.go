package profiles

import (
	"bytes"
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

const inspectionOnlyRights = 1

type absentPredecessorRun struct {
	f             inFlightGuardFixture
	first, second Delivery
	probeUUID     string
}

// startAbsentPredecessor stops with the predecessor observation served, so
// each test decides what the device reports and under which rights.
func startAbsentPredecessor(ctx context.Context, t *testing.T) absentPredecessorRun {
	t.Helper()
	f := newInFlightGuardFixture(ctx, t)
	first := f.upload(ctx, t, "First profile", "absent-predecessor-first")
	served, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || served.Command == nil || served.Command.UUID != first.CommandUUID {
		t.Fatalf("first poll=%#v err=%v", served, err)
	}
	second := f.upload(ctx, t, "Second profile", "absent-predecessor-second")
	if second.CommandUUID != "" {
		t.Fatal("replacement bypassed the in-flight predecessor")
	}
	probe, err := f.queue.ReportAndNext(ctx, f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || probe.Command == nil || probe.Command.RequestType != "ProfileList" {
		t.Fatalf("predecessor observation=%#v err=%v", probe.Command, err)
	}
	return absentPredecessorRun{f: f, first: first, second: second, probeUUID: probe.Command.UUID}
}

func (run absentPredecessorRun) reportAbsent(ctx context.Context, t *testing.T) *mdmcommand.QueueCommand {
	t.Helper()
	observation, err := plist.Marshal(map[string]any{"ProfileList": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	next, err := run.f.queue.ReportAndNext(ctx, run.f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: run.probeUUID, Raw: observation})
	if err != nil {
		t.Fatalf("observation result: %v", err)
	}
	var blocked bool
	if err := run.f.h.ApplicationPool().QueryRow(ctx, `SELECT blocking_predecessor_queue_id IS NOT NULL FROM mdm_profile_assignments WHERE id=$1`, run.first.AssignmentID).Scan(&blocked); err != nil {
		t.Fatal(err)
	}
	if blocked {
		t.Fatal("observed absence left the predecessor barrier in place")
	}
	return next.Command
}

func (run absentPredecessorRun) setRights(ctx context.Context, t *testing.T, mask int64) {
	t.Helper()
	if _, err := run.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=$2 WHERE enrolment_id=$1`, run.f.enrolment, mask); err != nil {
		t.Fatal(err)
	}
}

func (run absentPredecessorRun) replacementInstalls(ctx context.Context, t *testing.T) int {
	t.Helper()
	var count int
	if err := run.f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_profile_command_ownership ownership JOIN mdm_profile_route_actions action ON action.id=ownership.action_id WHERE ownership.assignment_id=$1 AND action.action='install' AND ownership.profile_id=$2::uuid`, run.first.AssignmentID, run.second.ProfileID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestObservedAbsentPredecessorQueuesReplacementOnce(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	run := startAbsentPredecessor(ctx, t)
	command := run.reportAbsent(ctx, t)
	if command == nil || command.RequestType != "InstallProfile" {
		t.Fatalf("replacement was not delivered on the next poll: %#v", command)
	}
	var owned string
	if err := run.f.h.ApplicationPool().QueryRow(ctx, `SELECT profile_id::text FROM mdm_profile_command_ownership WHERE command_uuid=$1`, command.UUID).Scan(&owned); err != nil {
		t.Fatal(err)
	}
	if owned != run.second.ProfileID {
		t.Fatalf("delivered profile=%s want replacement %s", owned, run.second.ProfileID)
	}
	for range 2 {
		if err := run.f.store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if count := run.replacementInstalls(ctx, t); count != 1 {
		t.Fatalf("replacement queued %d times", count)
	}
	again, err := run.f.queue.ReportAndNext(ctx, run.f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || again.Command == nil || again.Command.UUID != command.UUID {
		t.Fatalf("idle poll must re-serve the one replacement: %#v err=%v", again.Command, err)
	}
}

func TestObservedAbsentPredecessorRecoveredByReconcile(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	run := startAbsentPredecessor(ctx, t)
	// Inspection still answers the observation, but the replacement cannot be
	// issued in that transaction, so only the reconciler can start it later.
	run.setRights(ctx, t, inspectionOnlyRights)
	if command := run.reportAbsent(ctx, t); command != nil {
		t.Fatalf("install issued without the installation right: %#v", command)
	}
	if count := run.replacementInstalls(ctx, t); count != 0 {
		t.Fatalf("replacement queued %d times without the right", count)
	}
	run.setRights(ctx, t, 8191)
	for range 2 {
		if err := run.f.store.Reconcile(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if count := run.replacementInstalls(ctx, t); count != 1 {
		t.Fatalf("reconciler queued the replacement %d times", count)
	}
	next, err := run.f.queue.ReportAndNext(ctx, run.f.enrolment, mdmcommand.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallProfile" {
		t.Fatalf("replacement not delivered after reconcile: %#v err=%v", next.Command, err)
	}
}

func TestObservedAbsentPredecessorSurvivesRouteReselection(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	run := startAbsentPredecessor(ctx, t)
	run.setRights(ctx, t, inspectionOnlyRights)
	if command := run.reportAbsent(ctx, t); command != nil {
		t.Fatalf("install issued without the installation right: %#v", command)
	}
	var before int64
	if err := run.f.h.MigrationPool().QueryRow(ctx, `UPDATE mdm_profile_assignments SET desired_route='declarative' WHERE id=$1 RETURNING generation`, run.first.AssignmentID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	run.setRights(ctx, t, 8191)
	if err := run.f.store.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var after int64
	if err := run.f.h.ApplicationPool().QueryRow(ctx, `SELECT generation FROM mdm_profile_assignments WHERE id=$1`, run.first.AssignmentID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before+1 {
		t.Fatalf("route reselection generation=%d want %d", after, before+1)
	}
	if count := run.replacementInstalls(ctx, t); count != 1 {
		t.Fatalf("reselected generation queued the replacement %d times", count)
	}
}

func TestObservedAbsentPredecessorKeepsAuthorityFence(t *testing.T) {
	t.Parallel()
	forgeries := map[string]func(context.Context, *testing.T, absentPredecessorRun){
		"unrelated digest": func(ctx context.Context, t *testing.T, run absentPredecessorRun) {
			run.setReceiptDigest(ctx, t, bytes.Repeat([]byte{0xab}, 32))
		},
		"digest that omits the predecessor the generation was authorised over": func(ctx context.Context, t *testing.T, run absentPredecessorRun) {
			run.setReceiptDigest(ctx, t, run.currentUnionWithoutPredecessor(ctx, t))
		},
		"old digest carried into a newer generation": func(ctx context.Context, t *testing.T, run absentPredecessorRun) {
			receipt := uuid.New()
			digest := bytes.Repeat([]byte{0xcd}, 32)
			if _, err := run.f.h.MigrationPool().Exec(ctx, `INSERT INTO mdm_profile_intent_receipts(id,idempotency_digest,request_fingerprint,assignment_id,generation,actor_user_id,actor_session_id,authority,desired_profile_id,desired_present,authorised_profile_set_digest,created_at)
SELECT $2,$3,request_fingerprint,receipt.assignment_id,receipt.generation+1,actor_user_id,actor_session_id,authority,receipt.desired_profile_id,receipt.desired_present,authorised_profile_set_digest,clock_timestamp()
FROM mdm_profile_intent_receipts receipt JOIN mdm_profile_assignments assignment ON assignment.authority_receipt_id=receipt.id WHERE assignment.id=$1`, run.first.AssignmentID, receipt, digest); err != nil {
				t.Fatal(err)
			}
			if _, err := run.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET generation=generation+1,authority_receipt_id=$2 WHERE id=$1`, run.first.AssignmentID, receipt); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, forge := range forgeries {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			run := startAbsentPredecessor(ctx, t)
			run.setRights(ctx, t, inspectionOnlyRights)
			if command := run.reportAbsent(ctx, t); command != nil {
				t.Fatalf("install issued without the installation right: %#v", command)
			}
			forge(ctx, t, run)
			run.setRights(ctx, t, 8191)
			if err := run.f.store.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			if count := run.replacementInstalls(ctx, t); count != 0 {
				t.Fatalf("forged authority queued the replacement %d times", count)
			}
		})
	}
}

// Only an observation that proved the predecessor absent may keep it in the
// set. One that found it installed has no such standing once it is replaced.
func TestPredecessorObservedPresentIsNotKeptInAuthoritySet(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	run := startAbsentPredecessor(ctx, t)
	report := func(commandUUID string, installed ...any) *mdmcommand.QueueCommand {
		t.Helper()
		observation, err := plist.Marshal(map[string]any{"ProfileList": installed})
		if err != nil {
			t.Fatal(err)
		}
		next, err := run.f.queue.ReportAndNext(ctx, run.f.enrolment, mdmcommand.Result{Status: "Acknowledged", CommandUUID: commandUUID, Raw: observation})
		if err != nil {
			t.Fatal(err)
		}
		return next.Command
	}
	install := report(run.probeUUID, map[string]any{"PayloadIdentifier": run.first.ProfileIdentifier, "PayloadUUID": run.first.ProfileUUID})
	if install == nil || install.RequestType != "InstallProfile" {
		t.Fatalf("replacement after observed presence: %#v", install)
	}
	observe := report(install.UUID)
	if observe == nil || observe.RequestType != "ProfileList" {
		t.Fatalf("install observation: %#v", observe)
	}
	report(observe.UUID, map[string]any{"PayloadIdentifier": run.second.ProfileIdentifier, "PayloadUUID": run.second.ProfileUUID})
	var effective string
	if err := run.f.h.ApplicationPool().QueryRow(ctx, `SELECT effective_profile_id::text FROM mdm_profile_assignments WHERE id=$1`, run.first.AssignmentID).Scan(&effective); err != nil {
		t.Fatal(err)
	}
	if effective != run.second.ProfileID {
		t.Fatalf("effective=%s want replacement %s", effective, run.second.ProfileID)
	}
	tx, err := run.f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{run.f.enrolment}})
	if err != nil {
		t.Fatal(err)
	}
	valid, err := run.f.store.validateDelayedAssignmentTx(ctx, tx, scope, run.f.enrolment, uuid.MustParse(run.first.AssignmentID))
	if err != nil || valid {
		t.Fatalf("predecessor observed present still counted: valid=%t err=%v", valid, err)
	}
}

func (run absentPredecessorRun) setReceiptDigest(ctx context.Context, t *testing.T, digest []byte) {
	t.Helper()
	tag, err := run.f.h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_intent_receipts SET authorised_profile_set_digest=$2 WHERE id=(SELECT authority_receipt_id FROM mdm_profile_assignments WHERE id=$1)`, run.first.AssignmentID, digest)
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("set receipt digest rows=%d err=%v", tag.RowsAffected(), err)
	}
}

// currentUnionWithoutPredecessor is the live device set alone, the value a
// check that simply forgot the resolved predecessor would accept.
func (run absentPredecessorRun) currentUnionWithoutPredecessor(ctx context.Context, t *testing.T) []byte {
	t.Helper()
	tx, err := run.f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1::uuid`, run.second.ProfileID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(tx), run.f.enrolment)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := NewValidator(16 << 20)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := validator.Validate(raw, target)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := profileAuthorityUnion(ctx, tx, validator, run.f.enrolment, profile, target)
	if err != nil {
		t.Fatal(err)
	}
	return digest[:]
}
