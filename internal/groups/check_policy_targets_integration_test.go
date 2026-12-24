package groups

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A static group targeted by a live compliance check policy chooses which
// devices a (possibly reduced) check set applies to, so its membership moves
// only with the authority that writes the policy: a fresh native Owner session, or
// an agent grant of an Owner.
func TestCheckPolicyTargetedGroupRefusesChangesWithoutPolicyAuthority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedFreshOwner(ctx, t, h)
	admin := seedGroupSession(ctx, t, h, "admin")
	first := seedGroupEndpoint(ctx, t, h, owner.UserID, "first")
	second := seedGroupEndpoint(ctx, t, h, owner.UserID, "second")
	service := newGroupService(h)

	create := func(name string) string {
		created, err := service.Create(ctx, CreateInput{UserID: admin.UserID, SessionID: admin.ID, Name: name, EndpointIDs: []string{first}, IdempotencyDigest: testDigest("create-" + name), RequestFingerprint: testDigest("create-body-" + name)})
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		return created.Group.ID
	}
	targeted := create("Policy targeted")
	untargeted := create("Untargeted")

	policy := seedCheckPolicyTarget(ctx, t, h, owner, targeted)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}

	reviseAs := func(userID, sessionID, groupID, key string) error {
		_, err := service.Revise(ctx, ReviseInput{UserID: userID, SessionID: sessionID, GroupID: groupID, Name: "Renamed " + key, EndpointIDs: []string{first, second}, IdempotencyDigest: testDigest("revise-" + key), RequestFingerprint: testDigest("revise-body-" + key)})
		return err
	}

	// An Admin holds device-groups.manage only: refused, rows unchanged.
	before := membershipRows(ctx, t, h.ApplicationPool())
	if err := reviseAs(admin.UserID, admin.ID, targeted, "admin-targeted"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin revise of a policy-targeted group = %v, want forbidden", err)
	}
	if after := membershipRows(ctx, t, h.ApplicationPool()); !reflect.DeepEqual(before, after) {
		t.Fatal("the admin refusal changed group rows")
	}
	// The refusal follows the policy, not the role.
	if err := reviseAs(admin.UserID, admin.ID, untargeted, "admin-untargeted"); err != nil {
		t.Fatalf("admin revise of an untargeted group: %v", err)
	}
	// A fresh native Owner may change it.
	if err := reviseAs(owner.UserID, owner.ID, targeted, "owner-targeted"); err != nil {
		t.Fatalf("fresh owner revise of a policy-targeted group: %v", err)
	}
	if got := currentMembers(ctx, t, h, targeted); !reflect.DeepEqual(got, sortedStrings([]string{first, second})) {
		t.Fatalf("members after the owner revise = %v", got)
	}
	// So may an agent grant of that Owner, which writes the policy without step-up.
	agent, agentCtx := admitGroupAgent(ctx, t, h, owner)
	if _, err := service.Revise(agentCtx, ReviseInput{UserID: agent.UserID, GroupID: targeted, Name: "Agent", EndpointIDs: []string{first}, IdempotencyDigest: testDigest("revise-agent"), RequestFingerprint: testDigest("revise-body-agent")}); err != nil {
		t.Fatalf("agent revise of a policy-targeted group: %v", err)
	}
	if got := currentMembers(ctx, t, h, targeted); !reflect.DeepEqual(got, []string{first}) {
		t.Fatalf("members after the agent revise = %v", got)
	}
	// Once the policy is retired the group is ordinary again.
	exec(`UPDATE compliance_check_policies SET retired_at = clock_timestamp(), current_revision = 2 WHERE id = $1`, policy)
	if err := reviseAs(admin.UserID, admin.ID, targeted, "admin-after-retire"); err != nil {
		t.Fatalf("admin revise after the policy is retired: %v", err)
	}
}

// seedCheckPolicyTarget assigns a new live compliance check policy to groupID.
func seedCheckPolicyTarget(ctx context.Context, t *testing.T, h *testdb.Harness, owner auth.Session, groupID string) uuid.UUID {
	t.Helper()
	policy := uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO compliance_check_policies(id,name,platform,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Reduced','macos',1,$2,clock_timestamp(),clock_timestamp())`, policy, owner.UserID)
	exec(`INSERT INTO compliance_check_policy_revisions(policy_id,revision,name,rule_ids,group_ids,platform_policy_version,retired,changed_by_user_id,changed_at) VALUES($1,1,'Reduced','{firewall}',ARRAY[$2::uuid],2,false,$3,clock_timestamp())`, policy, groupID, owner.UserID)
	exec(`INSERT INTO compliance_check_policy_groups(policy_id,group_id) VALUES($1,$2)`, policy, groupID)
	return policy
}
