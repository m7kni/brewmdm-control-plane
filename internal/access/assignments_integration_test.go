package access

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Read the version before the write, outside the service transaction, as a caller does.
func displayed(ctx context.Context, t *testing.T, service *Service, user string) AssignmentProjection {
	t.Helper()
	tx, err := service.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	result, err := ReadAssignments(ctx, tx, user)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func assignChoice(ctx context.Context, t *testing.T, service *Service, actor auth.Session, user string, choice RoleChoice) error {
	t.Helper()
	_, err := service.SetAssignments(ctx, actor, user, AssignmentSet{Assignments: []RoleChoice{choice}, ExpectedVersion: displayed(ctx, t, service, user).Version})
	return err
}

func assignScope(ctx context.Context, t *testing.T, service *Service, actor auth.Session, user string, groups []string) error {
	t.Helper()
	current := displayed(ctx, t, service, user)
	choice := current.Assignments[0].RoleChoice
	choice.Scope = Scope{Kind: "fleet"}
	if groups != nil {
		choice.Scope = Scope{Kind: "groups", DeviceGroupIDs: groups}
	}
	_, err := service.SetAssignments(ctx, actor, user, AssignmentSet{Assignments: []RoleChoice{choice}, ExpectedVersion: current.Version})
	return err
}

func applyTestAction(ctx context.Context, t *testing.T, service *Service, actor auth.Session, user, action string, role authz.Role) error {
	t.Helper()
	if action == replaceAssignments {
		return assignChoice(ctx, t, service, actor, user, RoleChoice{Role: role, Scope: Scope{Kind: "fleet"}})
	}
	return service.ChangeLifecycle(ctx, actor, user, action)
}

func TestAssignmentReplacementRefusesStaleOrConflictingInput(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	person := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	before := displayed(f.ctx, t, f.service, person.UserID)
	choice := RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "fleet"}}
	set := func(version string, choices ...RoleChoice) error {
		_, err := f.service.SetAssignments(f.ctx, f.owner, person.UserID, AssignmentSet{ExpectedVersion: version, Assignments: choices})
		return err
	}
	for _, bad := range []string{"", strings.Repeat("a", 63), strings.Repeat("A", 64), strings.Repeat("z", 64)} {
		if err := set(bad, choice); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad version: %v", err)
		}
	}
	for _, bad := range [][]RoleChoice{
		nil, {choice, choice}, {choice, {Role: authz.Operator, Scope: Scope{Kind: "fleet"}}},
		{{Role: authz.Operator}}, {{Role: authz.Operator, Scope: Scope{Kind: "groups"}}},
		{{Role: authz.Operator, Scope: Scope{Kind: "fleet", DeviceGroupIDs: []string{}}}},
		{{Role: authz.Operator, CustomRoleID: uuid.NewString(), Scope: Scope{Kind: "fleet"}}},
	} {
		if err := set(before.Version, bad...); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("bad choices %+v: %v", bad, err)
		}
	}
	if err := set(before.Version, RoleChoice{Role: authz.Auditor, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{uuid.NewString()}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("unknown group: %v", err)
	}
	if f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1`, person.UserID) != 0 || displayed(f.ctx, t, f.service, person.UserID).Version != before.Version {
		t.Fatal("refusal committed a role, scope or audit event")
	}
	// Competing saves from the same projection cannot overwrite one another.
	results := make(chan error, 2)
	for _, role := range []authz.Role{authz.Admin, authz.Auditor} {
		go func() { results <- set(before.Version, RoleChoice{Role: role, Scope: Scope{Kind: "fleet"}}) }()
	}
	a, b := <-results, <-results
	oneWinner := a == nil && errors.Is(b, ErrConflict) || b == nil && errors.Is(a, ErrConflict)
	if !oneWinner {
		t.Fatalf("competing saves: %v / %v", a, b)
	}
	if f.count(`SELECT count(*) FROM access_assignments a JOIN audit_events e ON e.id=a.current_role_event_id WHERE a.id=$1 AND a.user_id=$2 AND a.role IN ('admin','auditor') AND a.role_source='local' AND e.subject_id=a.user_id AND e.actor_user_id=$3 AND e.event_type='user.role-assigned'`, before.Assignments[0].ID, person.UserID, f.owner.UserID) != 1 || f.count(`SELECT count(*) FROM audit_events WHERE event_type='user.role.changed' AND subject_id=$1`, person.UserID) != 1 {
		t.Fatal("winner did not preserve the assignment ID with exactly one audited edit")
	}
}

func TestScopedAssignmentKeepsEmptyLimitsAndEvidence(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	one, two := seedScopeGroup(f.ctx, t, f.h, f.owner.UserID), seedScopeGroup(f.ctx, t, f.h, f.owner.UserID)
	request := PreassignRequest{Subject: "limited-subject", Role: authz.Operator, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{two, one}}}
	beforeUsers := f.count(`SELECT count(*) FROM users`)
	for _, tc := range []struct {
		role  authz.Role
		scope Scope
		want  error
	}{
		{authz.Operator, Scope{}, ErrInvalidInput},
		{authz.Admin, request.Scope, ErrConflict},
		{authz.Operator, Scope{Kind: "groups", DeviceGroupIDs: []string{uuid.NewString()}}, ErrConflict},
	} {
		invalid := PreassignRequest{Subject: request.Subject, Role: tc.role, Scope: tc.scope}
		if _, err := f.service.Preassign(f.ctx, f.owner, invalid); !errors.Is(err, tc.want) {
			t.Fatalf("bad scope: got %v, want %v", err, tc.want)
		}
	}
	if f.count(`SELECT count(*) FROM users`) != beforeUsers || f.count(`SELECT count(*) FROM audit_events WHERE event_type IN ('user.role-assigned','user.preassigned','access.user.device-scope.changed')`) != 0 {
		t.Fatal("refused preassignment wrote a user or audit event")
	}
	person, err := f.service.Preassign(f.ctx, f.owner, request)
	if err != nil || !person.Created {
		t.Fatalf("scoped preassignment: %+v %v", person, err)
	}
	request.Scope.DeviceGroupIDs = []string{one, two}
	if again, err := f.service.Preassign(f.ctx, f.owner, request); err != nil || again.Created || again.UserID != person.UserID {
		t.Fatalf("identical preassignment: %+v %v", again, err)
	}
	request.Scope = Scope{Kind: "fleet"}
	if _, err := f.service.Preassign(f.ctx, f.owner, request); !errors.Is(err, ErrConflict) {
		t.Fatalf("scope conflict: %v", err)
	}
	before := displayed(f.ctx, t, f.service, person.UserID)
	ids := []string{one, two}
	slices.Sort(ids)
	if before.Assignments[0].ID == person.UserID || !slices.Equal(before.Assignments[0].Scope.DeviceGroupIDs, ids) {
		t.Fatalf("stored preassignment: %+v", before)
	}
	empty := RoleChoice{Role: authz.Operator, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{}}}
	saved, err := f.service.SetAssignments(f.ctx, f.owner, person.UserID, AssignmentSet{ExpectedVersion: before.Version, Assignments: []RoleChoice{empty}})
	if err != nil || saved.Version == before.Version || saved.Assignments[0].Scope.DeviceGroupIDs == nil || len(saved.Assignments[0].Scope.DeviceGroupIDs) != 0 {
		t.Fatalf("empty save: %+v %v", saved, err)
	}
	if f.count(`SELECT count(*) FROM access_assignments a JOIN audit_events e ON e.id=a.current_role_event_id WHERE a.user_id=$1 AND a.id=$2 AND a.limited AND a.set_by_user_id=$3 AND a.set_at IS NOT NULL AND NOT EXISTS(SELECT FROM access_assignment_groups WHERE assignment_id=a.id) AND e.data->>'source'='explicit'`, person.UserID, before.Assignments[0].ID, f.owner.UserID) != 1 {
		t.Fatal("scope edit lost original role evidence or stored groups")
	}
	events := readScopeAudit(f.ctx, t, f.h, person.UserID)
	if len(events) != 2 || !slices.Equal(events[0].groups, ids) || events[1].isNull || len(events[1].groups) != 0 {
		t.Fatalf("scope audit: %+v", events)
	}
	custom := f.customRole("Limited administrator", string(authz.FleetRead))
	empty.Role, empty.CustomRoleID = "", custom
	if err := assignChoice(f.ctx, t, f.service, f.owner, person.UserID, empty); err != nil {
		t.Fatal(err)
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, person.UserID, Disable); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role='custom' AND custom_role_id=$2 AND limited`, person.UserID, custom) != 1 {
		t.Fatal("disabled assignment lost empty scope or role reference")
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, person.UserID, Reinstate); err != nil {
		t.Fatal(err)
	}
	if err := f.service.ChangeLifecycle(f.ctx, f.owner, person.UserID, Remove); err != nil {
		t.Fatal(err)
	}
	if f.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1`, person.UserID) != 0 || f.count(`SELECT count(*) FROM users WHERE id=$1 AND removed_at IS NOT NULL AND state='disabled'`, person.UserID) != 1 {
		t.Fatal("removal retained a live assignment or lost the tombstone")
	}
	if err := assignChoice(f.ctx, t, f.service, f.owner, person.UserID, empty); !errors.Is(err, ErrConflict) {
		t.Fatalf("removed assignment recreated: %v", err)
	}
}
