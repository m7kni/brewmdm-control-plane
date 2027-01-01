package declarative

import (
	"context"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Fleet-wide native declaration assignment (#3057): an all-devices layer
// claim reaches every eligible enrolment, including one enrolled after the
// claim, below device and group assignments of the same declaration and less
// excluded groups. The claim rows are written as the authoring service writes
// them; the delivery path under test is the declarative engine.

type standingFixture struct {
	operatorFixture
	ctx     context.Context
	engine  *PostgresEngine
	service *OperatorService
}

func newStandingFixture(t *testing.T) standingFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	t.Cleanup(cancel)
	f := newOperatorFixture(t, false)
	return standingFixture{operatorFixture: f, ctx: ctx, engine: NewPostgresEngine(f.harness.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true), service: newOperatorFixtureService(f)}
}

// enrol seeds a macOS device enrolment and turns declarative management on,
// which is the enrolment's first manifest evaluation.
func (f standingFixture) enrol(t *testing.T, channel string) uuid.UUID {
	t.Helper()
	enrolment := seedOperatorTarget(t, f.harness, channel)
	if err := f.engine.Enable(f.ctx, enrolment, "standing-test"); err != nil {
		t.Fatal(err)
	}
	return enrolment
}

// saveDeclaration saves an operator declaration assigned directly to the
// fixture's own enrolment only.
func (f standingFixture) saveDeclaration(t *testing.T, identifier string) uuid.UUID {
	t.Helper()
	result, err := f.service.Save(f.ctx, f.session, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: identifier, Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{f.enrolmentA.String()}}, identifier+"-save-key")
	if err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := f.harness.AdminPool().QueryRow(f.ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1`, identifier).Scan(&id); err != nil {
		t.Fatalf("saved declaration %s (%s): %v", identifier, result.Body, err)
	}
	return id
}

func standingDigest(t *testing.T) []byte {
	t.Helper()
	value := make([]byte, 32)
	if _, err := rand.Read(value); err != nil {
		t.Fatal(err)
	}
	return value
}

// claim records an all-devices claim on the declaration's current revision.
func (f standingFixture) claim(t *testing.T, declaration uuid.UUID, platform *string, exclusions ...uuid.UUID) uuid.UUID {
	t.Helper()
	id := f.recordClaim(t, f.harness.AdminPool().Exec, declaration, platform)
	for _, group := range exclusions {
		if _, err := f.harness.AdminPool().Exec(f.ctx, `INSERT INTO mdm_standing_profile_exclusions(assignment_id,group_id) VALUES($1,$2)`, id, group); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

func (f standingFixture) recordClaim(t *testing.T, exec func(context.Context, string, ...any) (pgconn.CommandTag, error), declaration uuid.UUID, platform *string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := exec(f.ctx, `WITH assignment AS (
 INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,display_name,current_revision,created_by_user_id,created_at,selector_platform)
 VALUES($1,'native-declaration','all-devices','Fleet fixture',1,$3,clock_timestamp(),$5) RETURNING id
)
INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,declaration_revision_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
SELECT assignment.id,1,'claim',d.current_revision_id,$3,$4,$6,$7,clock_timestamp() FROM assignment JOIN mdm_declarations d ON d.id=$2`,
		id, declaration, f.session.UserID, f.session.ID, platform, standingDigest(t), standingDigest(t)); err != nil {
		t.Fatal(err)
	}
	return id
}

func (f standingFixture) retract(t *testing.T, claim uuid.UUID) {
	t.Helper()
	if _, err := f.harness.AdminPool().Exec(f.ctx, `WITH revision AS (
 INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at)
 VALUES($1,2,'retracted',$2,$3,$4,$5,clock_timestamp()) RETURNING assignment_id
)
UPDATE mdm_layer_assignments SET current_revision=2 FROM revision WHERE id=revision.assignment_id`, claim, f.session.UserID, f.session.ID, standingDigest(t), standingDigest(t)); err != nil {
		t.Fatal(err)
	}
}

// group creates a device group whose current revision holds the enrolments.
func (f standingFixture) group(t *testing.T, members ...uuid.UUID) uuid.UUID {
	t.Helper()
	id := uuid.New()
	if _, err := f.harness.AdminPool().Exec(f.ctx, `WITH seeded AS (
 INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
 VALUES($1,'Excluded fixture',1,$2,now(),now()) RETURNING id,name
)
INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
SELECT id,1,name,decode(repeat('ab',32),'hex'),$2,now() FROM seeded`, id, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	for _, enrolment := range members {
		if _, err := f.harness.AdminPool().Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, id, enrolment); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// sweep runs the maintenance pass that re-evaluates every DDM enrolment.
func (f standingFixture) sweep(t *testing.T) {
	t.Helper()
	if _, err := f.engine.ReconcileStatusSubscriptionsCount(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// owner reports the row's owner at the enrolment: "standing:<claim>",
// "direct", "cohort" or "" when the declaration is not assigned there.
func (f standingFixture) owner(t *testing.T, declaration, enrolment uuid.UUID) string {
	t.Helper()
	var standing, cohort *uuid.UUID
	err := f.harness.AdminPool().QueryRow(f.ctx, `SELECT standing_assignment_id,cohort_workload_id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declaration, enrolment).Scan(&standing, &cohort)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ""
	case err != nil:
		t.Fatal(err)
	case standing != nil:
		return "standing:" + standing.String()
	case cohort != nil:
		return "cohort"
	}
	return "direct"
}

// manifestLists reports whether the enrolment's stored manifest lists the
// declaration, and its token.
func (f standingFixture) manifestLists(t *testing.T, enrolment uuid.UUID, identifier string) (bool, string) {
	t.Helper()
	var token, manifest string
	if err := f.harness.AdminPool().QueryRow(f.ctx, `SELECT declarations_token,manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolment).Scan(&token, &manifest); err != nil {
		t.Fatal(err)
	}
	return strings.Contains(manifest, `"`+identifier+`"`), token
}

func TestStandingDeclarationReachesAnEnrolmentOnItsFirstEvaluation(t *testing.T) {
	t.Parallel()
	f := newStandingFixture(t)
	const identifier = "com.example.standing-first"
	declaration := f.saveDeclaration(t, identifier)
	claim := f.claim(t, declaration, nil)

	later := f.enrol(t, "standing-enrols-later")
	if got := f.owner(t, declaration, later); got != "standing:"+claim.String() {
		t.Fatalf("enrolment that arrived after the claim: owner %q, want the claim", got)
	}
	if listed, _ := f.manifestLists(t, later, identifier); !listed {
		t.Fatal("first evaluated manifest of a later enrolment omits the all-devices declaration")
	}
	// The direct assignment the declaration was saved with is not adopted.
	f.sweep(t)
	if got := f.owner(t, declaration, f.enrolmentA); got != "direct" {
		t.Fatalf("direct assignment owner after the sweep: %q", got)
	}
}

func TestStandingDeclarationSweepReachesEnrolledDevicesAndAsksThemToSync(t *testing.T) {
	t.Parallel()
	f := newStandingFixture(t)
	const identifier = "com.example.standing-sweep"
	existing := f.enrol(t, "standing-already-enrolled")
	declaration := f.saveDeclaration(t, identifier)
	if got := f.owner(t, declaration, existing); got != "" {
		t.Fatalf("enrolment owner before any claim: %q", got)
	}
	claim := f.claim(t, declaration, nil)
	f.sweep(t)
	if got := f.owner(t, declaration, existing); got != "standing:"+claim.String() {
		t.Fatalf("enrolled device after the sweep: owner %q, want the claim", got)
	}
	listed, token := f.manifestLists(t, existing, identifier)
	if !listed {
		t.Fatal("sweep left the all-devices declaration out of the manifest")
	}
	var owed string
	if err := f.harness.AdminPool().QueryRow(f.ctx, `SELECT declarations_token FROM mdm_automatic_declarative_syncs WHERE enrolment_id=$1`, existing).Scan(&owed); err != nil || owed != token {
		t.Fatalf("sweep that changed the assignment set owes sync for token %q, want %q: %v", owed, token, err)
	}

	f.retract(t, claim)
	f.sweep(t)
	if got := f.owner(t, declaration, existing); got != "" {
		t.Fatalf("retracted claim left owner %q", got)
	}
	if listed, _ := f.manifestLists(t, existing, identifier); listed {
		t.Fatal("retracted all-devices declaration is still listed")
	}
	if got := f.owner(t, declaration, f.enrolmentA); got != "direct" {
		t.Fatalf("retraction touched the direct assignment: owner %q", got)
	}
}

func TestStandingDeclarationRanksBelowDeviceAndGroupAssignments(t *testing.T) {
	t.Parallel()
	f := newStandingFixture(t)
	const identifier = "com.example.standing-precedence"
	declaration := f.saveDeclaration(t, identifier)
	claim := f.claim(t, declaration, nil)
	device := f.enrol(t, "standing-precedence-device")
	grouped := f.enrol(t, "standing-precedence-group")
	if f.owner(t, declaration, device) != "standing:"+claim.String() || f.owner(t, declaration, grouped) != "standing:"+claim.String() {
		t.Fatal("claim did not reach the new enrolments")
	}

	// A device assignment takes the row over and keeps it while it exists.
	if _, err := f.service.Assign(f.ctx, f.session, declaration.String(), device.String(), "standing-precedence-assign"); err != nil {
		t.Fatalf("direct assignment over an all-devices row: %v", err)
	}
	f.sweep(t)
	if got := f.owner(t, declaration, device); got != "direct" {
		t.Fatalf("device assignment owner after the sweep: %q", got)
	}
	// Removing it hands the device back to the fleet claim in the same write.
	if _, err := f.service.Unassign(f.ctx, f.session, declaration.String(), device.String(), "standing-precedence-unassign-1"); err != nil {
		t.Fatalf("direct unassignment: %v", err)
	}
	if got := f.owner(t, declaration, device); got != "standing:"+claim.String() {
		t.Fatalf("after the device assignment left: owner %q, want the claim", got)
	}
	if listed, _ := f.manifestLists(t, device, identifier); !listed {
		t.Fatal("declaration left the manifest between device and fleet ownership")
	}
	// The fleet row itself is not the device's to remove: exclude a group.
	before := operatorEffects(t, f.operatorFixture)
	_, err := f.service.Unassign(f.ctx, f.session, declaration.String(), device.String(), "standing-precedence-unassign-2")
	if !errors.Is(err, ErrOperatorConflict) || OperatorConflictCause(err) != "standing-owned-assignment" {
		t.Fatalf("direct unassignment of an all-devices row = %v (cause %q)", err, OperatorConflictCause(err))
	}
	requireOperatorEffectsUnchanged(t, f.operatorFixture, before)
	if err := f.engine.Unassign(f.ctx, declaration, device); !errors.Is(err, ErrStandingOwnedAssignment) {
		t.Fatalf("engine unassignment of an all-devices row = %v", err)
	}

	// A group's cohort row is never adopted, and its removal hands back.
	workload := uuid.New()
	if _, err := f.harness.AdminPool().Exec(f.ctx, `UPDATE mdm_declaration_assignments SET standing_assignment_id=NULL,cohort_workload_id=$1 WHERE declaration_id=$2 AND enrolment_id=$3`, workload, declaration, grouped); err != nil {
		t.Fatal(err)
	}
	f.sweep(t)
	if got := f.owner(t, declaration, grouped); got != "cohort" {
		t.Fatalf("cohort-owned row after the sweep: owner %q", got)
	}
	tx, err := f.harness.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	scope, err := mdmboundary.LockTargetMutationScope(f.ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{grouped}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.engine.UnassignCohortTx(f.ctx, tx, scope, declaration, grouped); err != nil {
		t.Fatalf("cohort unassignment: %v", err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.owner(t, declaration, grouped); got != "standing:"+claim.String() {
		t.Fatalf("after the cohort left: owner %q, want the claim", got)
	}
}

func TestStandingDeclarationHonoursExclusionsAndPlatform(t *testing.T) {
	t.Parallel()
	f := newStandingFixture(t)
	included := f.enrol(t, "standing-scope-included")
	excluded := f.enrol(t, "standing-scope-excluded")
	group := f.group(t, excluded)

	fleet := f.saveDeclaration(t, "com.example.standing-excluding")
	claim := f.claim(t, fleet, nil, group)
	macOS := "macos"
	mac := f.saveDeclaration(t, "com.example.standing-macos")
	macClaim := f.claim(t, mac, &macOS)
	iOS := "ios"
	mobile := f.saveDeclaration(t, "com.example.standing-ios")
	f.claim(t, mobile, &iOS)
	f.sweep(t)

	if got := f.owner(t, fleet, included); got != "standing:"+claim.String() {
		t.Fatalf("enrolment outside the excluded group: owner %q", got)
	}
	if got := f.owner(t, fleet, excluded); got != "" {
		t.Fatalf("member of an excluded group was assigned: owner %q", got)
	}
	for _, enrolment := range []uuid.UUID{included, excluded} {
		if got := f.owner(t, mac, enrolment); got != "standing:"+macClaim.String() {
			t.Fatalf("macOS claim on a Mac: owner %q", got)
		}
		if got := f.owner(t, mobile, enrolment); got != "" {
			t.Fatalf("iOS claim reached a Mac: owner %q", got)
		}
	}

	// Leaving the excluded group is a live audience change, not a publish.
	if _, err := f.harness.AdminPool().Exec(f.ctx, `WITH revision AS (
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 SELECT id,2,name,decode(repeat('cd',32),'hex'),$2,now(),1 FROM device_groups WHERE id=$1 RETURNING group_id
)
UPDATE device_groups SET current_revision=2 FROM revision WHERE id=revision.group_id`, group, f.session.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.harness.AdminPool().Exec(f.ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, group); err != nil {
		t.Fatal(err)
	}
	f.sweep(t)
	if got := f.owner(t, fleet, excluded); got != "standing:"+claim.String() {
		t.Fatalf("enrolment that left the excluded group: owner %q", got)
	}
	// Joining it again removes the fleet row at the next evaluation.
	if _, err := f.harness.AdminPool().Exec(f.ctx, `WITH revision AS (
 INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision)
 SELECT id,3,name,decode(repeat('ef',32),'hex'),$2,now(),2 FROM device_groups WHERE id=$1 RETURNING group_id
), member AS (
 INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT group_id,3,$3 FROM revision RETURNING group_id
)
UPDATE device_groups SET current_revision=3 FROM member WHERE id=member.group_id`, group, f.session.UserID, excluded); err != nil {
		t.Fatal(err)
	}
	f.sweep(t)
	if got := f.owner(t, fleet, excluded); got != "" {
		t.Fatalf("enrolment that rejoined the excluded group kept owner %q", got)
	}
}

func TestUnassignedRestoreRefusesStandingDeploymentAuthority(t *testing.T) {
	t.Parallel()
	f := newStandingFixture(t)
	id := f.saveDeclaration(t, "com.example.standing-restore")
	var original string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, id).Scan(&original); err != nil {
		t.Fatal(err)
	}
	request := OperatorSaveRequest{DeclarationID: id.String(), DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple",
		Identifier: "com.example.standing-restore", Payload: []byte(`{"StandardConfigurations":["active"]}`)}
	if _, err := f.service.Save(f.ctx, f.session, request, "standing-restore-newer"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Unassign(f.ctx, f.session, id.String(), f.enrolmentA.String(), "standing-restore-unassign"); err != nil {
		t.Fatal(err)
	}
	var current string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, id).Scan(&current); err != nil {
		t.Fatal(err)
	}
	tx, err := f.harness.AdminPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	if locked, err := StandingAssignableTx(f.ctx, tx, id); err != nil || locked.String() != current {
		t.Fatalf("standing authoring could not pin the current revision: %v", err)
	}
	f.recordClaim(t, tx.Exec, id, nil)
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	input := OperatorSaveRequest{DeclarationID: id.String(), Restore: &RevisionRestore{Source: original, Current: current, Targets: []string{}}}
	done := make(chan error, 1)
	go func() {
		_, restoreErr := f.service.Save(ctx, f.session, input, "standing-restore-refusal")
		done <- restoreErr
	}()
	blockerPID := tx.Conn().PgConn().PID()
	waitOperatorCondition(ctx, t, func() bool {
		select {
		case err := <-done:
			t.Fatalf("save-only restore completed before the standing claim committed: %v", err)
		default:
		}
		var waiting bool
		if err := f.harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::int=ANY(pg_blocking_pids(pid)))`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		return waiting
	})
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrOperatorConflict) {
			t.Fatalf("standing claim with no materialised devices should refuse the save-only restore: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var retained string
	if err := f.harness.ApplicationPool().QueryRow(f.ctx, `SELECT current_revision_id::text FROM mdm_declarations WHERE id=$1`, id).Scan(&retained); err != nil || retained != current {
		t.Fatalf("refused restore changed the head: %v", err)
	}
}
