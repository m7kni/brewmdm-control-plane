package vettedcommand

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func seedVettedEndpoint(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, status string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1::uuid,'seeded-'||$1::text,'test',$2,$3,clock_timestamp(),'macos','/opt/homebrew')`, id, status, owner.UserID); err != nil {
		t.Fatal(err)
	}
	return id
}

// reviseVettedGroup records a new revision holding exactly the given members.
func reviseVettedGroup(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, group string, revision int64, members ...string) {
	t.Helper()
	digest := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", group, revision)))
	err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		if revision == 1 {
			if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Seeded group',0,$2,clock_timestamp(),clock_timestamp())`, group, owner.UserID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,$2,'Seeded group',$3,$4,clock_timestamp(),NULLIF($2::bigint-1,0))`, group, revision, digest[:], owner.UserID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,$2,NULL,NULL)`, group, revision); err != nil {
			return err
		}
		for _, member := range members {
			if _, err := tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,$2,$3)`, group, revision, member); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=$2 WHERE id=$1`, group, revision)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func sorted(values []string) []string {
	out := append([]string(nil), values...)
	sort.Strings(out)
	return out
}

func TestGroupAssignmentReachesTheFrozenRevisionOnEveryRun(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, reader, one, two := seedVettedAuthority(ctx, t, h)
	runner := &vettedRunner{pool: h, actor: owner.UserID}
	service := NewService(h.ApplicationPool(), runner)
	three := seedVettedEndpoint(ctx, t, h, owner, "active")
	revoked := seedVettedEndpoint(ctx, t, h, owner, "active")
	group := uuid.NewString()
	reviseVettedGroup(ctx, t, h, owner, group, 1, three, revoked)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked' WHERE id=$1`, revoked); err != nil {
		t.Fatalf("revoke the seeded endpoint: %v", err)
	}
	check, err := service.Save(ctx, owner, SaveInput{Name: "grouped doctor", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{one}})
	if err != nil {
		t.Fatal(err)
	}
	if len(check.Groups) != 0 {
		t.Fatalf("a new check carries groups: %#v", check.Groups)
	}
	if got, err := service.SetGroups(ctx, owner, check.ID, []string{group}); err != nil || !reflect.DeepEqual(got, []GroupTarget{{GroupID: group, Revision: 1}}) {
		t.Fatalf("SetGroups = %#v, %v", got, err)
	}
	listed := func() []GroupTarget {
		t.Helper()
		checks, err := service.List(ctx, reader)
		if err != nil || len(checks) != 1 {
			t.Fatalf("List = %#v, %v", checks, err)
		}
		return checks[0].Groups
	}
	if !reflect.DeepEqual(listed(), []GroupTarget{{GroupID: group, Revision: 1}}) {
		t.Fatalf("listed groups = %#v", listed())
	}
	lastTargets := func() []string { return sorted(runner.endpoints[len(runner.endpoints)-1]) }
	if _, err := service.Start(ctx, owner, check.ID); err != nil {
		t.Fatal(err)
	}
	// The explicit device and the group's active member; the revoked member cannot take a command.
	if want := sorted([]string{one, three}); !reflect.DeepEqual(lastTargets(), want) {
		t.Fatalf("run targets = %v, want %v", lastTargets(), want)
	}
	// A later membership revision does not move the run.
	reviseVettedGroup(ctx, t, h, owner, group, 2, two)
	if _, err := service.Start(ctx, owner, check.ID); err != nil {
		t.Fatal(err)
	}
	if want := sorted([]string{one, three}); !reflect.DeepEqual(lastTargets(), want) {
		t.Fatalf("run after a newer group revision = %v, want the frozen %v", lastTargets(), want)
	}
	// A scheduled run takes the same frozen targets.
	scheduleID := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, scheduleID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if err := service.AssociateSchedule(ctx, owner, check.ID, scheduleID); err != nil {
		t.Fatal(err)
	}
	materialise := func() {
		t.Helper()
		if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			_, err = service.MaterializeScheduleInTx(ctx, tx, now, scheduleID, owner.UserID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	materialise()
	if want := sorted([]string{one, three}); !reflect.DeepEqual(lastTargets(), want) {
		t.Fatalf("scheduled run targets = %v, want %v", lastTargets(), want)
	}
	// Editing the assignment takes up the group's newer revision.
	if got, err := service.SetGroups(ctx, owner, check.ID, []string{group}); err != nil || !reflect.DeepEqual(got, []GroupTarget{{GroupID: group, Revision: 2}}) {
		t.Fatalf("SetGroups again = %#v, %v", got, err)
	}
	if _, err := service.Start(ctx, owner, check.ID); err != nil {
		t.Fatal(err)
	}
	if want := sorted([]string{one, two}); !reflect.DeepEqual(lastTargets(), want) {
		t.Fatalf("run after re-assigning = %v, want %v", lastTargets(), want)
	}
	// Withdrawing every group leaves the explicit devices.
	if got, err := service.SetGroups(ctx, owner, check.ID, nil); err != nil || len(got) != 0 {
		t.Fatalf("SetGroups empty = %#v, %v", got, err)
	}
	if _, err := service.Start(ctx, owner, check.ID); err != nil {
		t.Fatal(err)
	}
	if want := []string{one}; !reflect.DeepEqual(lastTargets(), want) {
		t.Fatalf("run after withdrawing = %v, want %v", lastTargets(), want)
	}
	var retired int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM vetted_command_group_targets WHERE vetted_command_id=$1 AND removed_at IS NOT NULL`, check.ID).Scan(&retired); err != nil || retired != 2 {
		t.Fatalf("retired assignment rows = %d, %v; the history stays", retired, err)
	}
}

func TestGroupAssignmentRefusals(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, reader, one, _ := seedVettedAuthority(ctx, t, h)
	service := NewService(h.ApplicationPool(), &vettedRunner{pool: h, actor: owner.UserID})
	check, err := service.Save(ctx, owner, SaveInput{Name: "refusals", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{one}})
	if err != nil {
		t.Fatal(err)
	}
	group := uuid.NewString()
	reviseVettedGroup(ctx, t, h, owner, group, 1, one)
	for name, c := range map[string]struct {
		session auth.Session
		check   string
		groups  []string
		want    error
	}{
		"a reader":      {reader, check.ID, []string{group}, ErrForbidden},
		"unknown check": {owner, uuid.NewString(), []string{group}, ErrNotFound},
		"unknown group": {owner, check.ID, []string{uuid.NewString()}, ErrNotFound},
		"duplicate":     {owner, check.ID, []string{group, group}, ErrInvalid},
		"malformed":     {owner, check.ID, []string{"nope"}, ErrInvalid},
		"too many":      {owner, check.ID, make([]string, savedCheckGroups+1), ErrInvalid},
	} {
		if _, err := service.SetGroups(ctx, c.session, c.check, c.groups); !errors.Is(err, c.want) {
			t.Errorf("%s: error = %v, want %v", name, err, c.want)
		}
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SetGroups(ctx, owner, check.ID, []string{group}); !errors.Is(err, ErrForbidden) {
		t.Errorf("stale session: error = %v, want forbidden", err)
	}
	var rows int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM vetted_command_group_targets`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("refused edits wrote %d rows: %v", rows, err)
	}
}

// The console counts what this list reports, so each outcome is seeded as the
// delivery tables hold it and read back through List.
func TestRunOutcomesComeFromSeededDeliveryRows(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, _, one, two := seedVettedAuthority(ctx, t, h)
	three := seedVettedEndpoint(ctx, t, h, owner, "active")
	four := seedVettedEndpoint(ctx, t, h, owner, "active")
	service := NewService(h.ApplicationPool(), &vettedRunner{pool: h, actor: owner.UserID})
	check, err := service.Save(ctx, owner, SaveInput{Name: "outcomes", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{one, two, three, four}})
	if err != nil {
		t.Fatal(err)
	}
	run, err := service.Start(ctx, owner, check.ID)
	if err != nil {
		t.Fatal(err)
	}
	seedVettedResult(ctx, t, h, run.CommandInvocationID, one, 0)
	seedVettedResult(ctx, t, h, run.CommandInvocationID, two, 2)
	seedVettedFailure(ctx, t, h, run.CommandInvocationID, three)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO command_targets(invocation_id,endpoint_id,state) VALUES($1,$2,'queued')`, run.CommandInvocationID, four); err != nil {
		t.Fatal(err)
	}
	checks, err := service.List(ctx, owner)
	if err != nil || len(checks) != 1 || len(checks[0].Runs) != 1 {
		t.Fatalf("List = %#v, %v", checks, err)
	}
	got := map[string]Outcome{}
	for _, result := range checks[0].Runs[0].Results {
		got[result.EndpointID] = result.Outcome
	}
	want := map[string]Outcome{one: Passed, two: Failed, three: Unreachable, four: Pending}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("outcomes = %v, want %v", got, want)
	}
}

func TestSaveRefusesALinuxTarget(t *testing.T) {
	ctx := context.Background()
	h := startVettedSchema(t)
	owner, _, endpointOne, endpointTwo := seedVettedAuthority(ctx, t, h)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE managed_endpoints SET platform='linux', homebrew_prefix='/home/linuxbrew/.linuxbrew' WHERE id=$1`, endpointTwo); err != nil {
		t.Fatal(err)
	}
	service := NewService(h.ApplicationPool(), &vettedRunner{pool: h, actor: owner.UserID})
	_, err := service.Save(ctx, owner, SaveInput{Name: "doctor check", Description: "saved", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{endpointOne, endpointTwo}})
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "Linux") {
		t.Fatalf("Save() with a Linux device error = %v, want invalid input naming Linux", err)
	}
}
