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
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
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
		nil, {}, {choice, choice}, {choice, {Role: authz.Auditor, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{}}}},
		{choice, {Role: authz.Operator}},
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

func TestLocalAssignmentSetKeepsIndependentScopesAndEvidence(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	person, err := f.preassign(f.owner, "local-scopes", authz.Auditor, "")
	if err != nil {
		t.Fatal(err)
	}
	before := displayed(f.ctx, t, f.service, person.UserID)
	auditor := before.Assignments[0]
	lab, office := seedScopeGroup(f.ctx, t, f.h, f.owner.UserID), seedScopeGroup(f.ctx, t, f.h, f.owner.UserID)
	operator := RoleChoice{Role: authz.Operator, Scope: Scope{Kind: "groups", DeviceGroupIDs: []string{office, lab}}}
	save := func(version string, choices ...RoleChoice) AssignmentProjection {
		t.Helper()
		p, err := f.service.SetAssignments(f.ctx, f.owner, person.UserID, AssignmentSet{ExpectedVersion: version, Assignments: choices})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	both := save(before.Version, operator, auditor.RoleChoice)
	if len(both.Assignments) != 2 || both.Version == before.Version {
		t.Fatalf("add operator: %+v", both)
	}
	if _, err := f.preassign(f.owner, "local-scopes", authz.Auditor, ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("preassignment over set: %v", err)
	}
	operator.Scope.DeviceGroupIDs = []string{lab}
	edited := save(both.Version, auditor.RoleChoice, operator)
	if edited.Version == both.Version || len(edited.Assignments) != 2 {
		t.Fatalf("narrow: %+v", edited)
	}
	for i, a := range edited.Assignments {
		if a.ID != both.Assignments[i].ID || a.Source == nil || *a.Source != "local" || a.Role != both.Assignments[i].Role {
			t.Fatalf("reordered grants: %+v", edited)
		}
		switch a.Role {
		case authz.Auditor:
			if a.ID != auditor.ID || a.Scope.Kind != "fleet" {
				t.Fatalf("auditor changed: %+v", a)
			}
		case authz.Operator:
			if a.Scope.Kind != "groups" || !slices.Equal(a.Scope.DeviceGroupIDs, []string{lab}) {
				t.Fatalf("operator scope: %+v", a)
			}
		default:
			t.Fatalf("unexpected grant: %+v", a)
		}
	}
	if again := save(edited.Version, operator, auditor.RoleChoice); again.Version != edited.Version {
		t.Fatal("reorder changed version")
	}
	if f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='user.role-assigned'`, person.UserID) != 2 || f.count(`SELECT count(*) FROM access_assignments a JOIN audit_events e ON a.current_role_event_id=e.id WHERE a.user_id=$1 AND e.data->>'preset'=a.role`, person.UserID) != 2 || len(readScopeAudit(f.ctx, t, f.h, person.UserID)) != 2 {
		t.Fatal("scope edit or reorder replaced assignment evidence")
	}
	if _, err := f.service.SetAssignments(f.ctx, f.owner, person.UserID, AssignmentSet{ExpectedVersion: both.Version, Assignments: []RoleChoice{operator}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale set: %v", err)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	principal, err := auth.ResolveActiveUserPrincipal(f.ctx, tx, uuid.MustParse(person.UserID), auth.LockNone)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		capability authz.Capability
		group      string
		permit     bool
	}{
		{authz.FleetRead, office, true}, {authz.OperationsCreate, lab, true}, {authz.OperationsCreate, office, false},
	} {
		decision, err := auth.Decide(f.ctx, tx, auth.Actor{Principal: principal}, auth.OperationFor("test.local.scope", tc.capability), devicescope.Target{Kind: devicescope.TargetGroup, ID: uuid.MustParse(tc.group)})
		if err != nil || (decision.Result == auth.Permit) != tc.permit {
			t.Fatalf("%+v: %+v %v", tc, decision, err)
		}
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	remaining := save(edited.Version, auditor.RoleChoice)
	if remaining.Version != before.Version || f.count(`SELECT count(*) FROM audit_events WHERE subject_id=$1 AND event_type='user.role.changed'`, person.UserID) != 2 {
		t.Fatalf("remove operator: %+v", remaining)
	}
}

func TestLocalAssignmentSetChecksEveryProtectedRole(t *testing.T) {
	t.Parallel()
	f := newProvisioningFixture(t)
	admin := seedLifecycleSession(f.ctx, t, f.h, authz.Admin)
	person := seedLifecycleSession(f.ctx, t, f.h, authz.Operator)
	fleet := Scope{Kind: "fleet"}
	set := func(actor auth.Session, roles ...authz.Role) error {
		p := displayed(f.ctx, t, f.service, person.UserID)
		request := AssignmentSet{ExpectedVersion: p.Version}
		for _, role := range roles {
			request.Assignments = append(request.Assignments, RoleChoice{Role: role, Scope: fleet})
		}
		_, err := f.service.SetAssignments(f.ctx, actor, person.UserID, request)
		return err
	}
	if err := set(admin, authz.Operator, authz.Admin); err != nil {
		t.Fatal(err)
	}
	if err := set(person, authz.Auditor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Admin self: %v", err)
	}
	if err := set(admin, authz.Operator, authz.Owner); !errors.Is(err, ErrForbidden) {
		t.Fatalf("grant Owner: %v", err)
	}
	if err := set(f.owner, authz.Operator, authz.Admin, authz.Owner); err != nil {
		t.Fatal(err)
	}
	if err := set(person, authz.Auditor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Owner self: %v", err)
	}
	if err := set(admin, authz.Auditor); !errors.Is(err, ErrForbidden) {
		t.Fatalf("replace Owner: %v", err)
	}
	if err := f.service.ChangeLifecycle(f.ctx, admin, person.UserID, Disable); !errors.Is(err, ErrForbidden) {
		t.Fatalf("disable Owner: %v", err)
	}
	if err := set(f.owner, authz.Operator, authz.Admin); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{Disable, Reinstate, Remove} {
		if err := f.service.ChangeLifecycle(f.ctx, admin, person.UserID, action); err != nil {
			t.Fatalf("%s multi-role Admin: %v", action, err)
		}
	}
	if f.count(`SELECT count(*) FROM users WHERE id=$1 AND removed_at IS NOT NULL AND state='disabled'`, person.UserID) != 1 {
		t.Fatal("Admin removal did not leave a tombstone")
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
