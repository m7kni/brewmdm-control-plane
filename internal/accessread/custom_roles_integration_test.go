package accessread

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The console picker's list names every live custom role, omits a retired one,
// and flags a role assignable only for a caller who holds access.mutate and
// every capability it grants (#3336). The Admin preset holds every grantable
// capability, so the subset refusal itself is pinned in TestWithinCeilingRefusesACapabilityTheHolderLacks.
func TestListCustomRolesForConsoleComputesAssignableByMe(t *testing.T) {
	t.Parallel()
	harness := startAccessReadSchema(t)
	ctx := context.Background()
	at := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	owner := seedAccessReadSession(ctx, t, harness, "owner", at)
	admin := seedAccessReadSession(ctx, t, harness, "admin", at)
	auditor := seedAccessReadSession(ctx, t, harness, "auditor", at)

	seed := func(name string, retired bool, capabilities ...authz.Capability) string {
		id := uuid.NewString()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO custom_roles (id, name, revision, created_by_user_id, created_at, updated_by_user_id, updated_at) VALUES ($1,$2,1,$3,clock_timestamp(),$3,clock_timestamp())`, id, name, owner.UserID); err != nil {
			t.Fatal(err)
		}
		for _, capability := range capabilities {
			if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO custom_role_capabilities (role_id, capability) VALUES ($1,$2)`, id, string(capability)); err != nil {
				t.Fatal(err)
			}
		}
		if retired {
			if _, err := harness.AdminPool().Exec(ctx, `UPDATE custom_roles SET revision=revision+1, retired_at=clock_timestamp(), retired_by_user_id=$2 WHERE id=$1`, id, owner.UserID); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	within := seed("Fleet reader", false, authz.FleetRead)
	seed("Retired", true, authz.FleetRead)

	service := NewService(harness.ApplicationPool(), 10)
	for _, tc := range []struct {
		name    string
		session func() (CustomRoleList, error)
		want    map[string]bool
	}{
		{"owner", func() (CustomRoleList, error) { return service.ListCustomRolesForConsole(ctx, owner) }, map[string]bool{within: true}},
		{"admin", func() (CustomRoleList, error) { return service.ListCustomRolesForConsole(ctx, admin) }, map[string]bool{within: true}},
		{"auditor", func() (CustomRoleList, error) { return service.ListCustomRolesForConsole(ctx, auditor) }, map[string]bool{within: false}},
	} {
		list, err := tc.session()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if len(list.Items) != len(tc.want) {
			t.Fatalf("%s: listed %d roles, want %d: %+v", tc.name, len(list.Items), len(tc.want), list.Items)
		}
		for _, item := range list.Items {
			assignable, listed := tc.want[item.ID]
			if !listed || item.AssignableByMe != assignable {
				t.Fatalf("%s: role %s (%s) assignableByMe = %t, want %t (listed %t)", tc.name, item.ID, item.Name, item.AssignableByMe, assignable, listed)
			}
		}
	}
}

func TestWithinCeilingRefusesACapabilityTheHolderLacks(t *testing.T) {
	auditor := authz.Preset(authz.Auditor)
	// Issue #84 AC1/AC4: WithinCeiling enforces both the assigner's subset
	// ceiling and capability read prerequisites. software.manage requires only
	// fleet.read and lies outside Auditor's preset.
	beyond := authz.SoftwareManage
	if auditor.Has(beyond) || !authz.Grantable().Has(beyond) {
		t.Fatalf("%s is not a grantable capability beyond Auditor", beyond)
	}
	if access.WithinCeiling(auditor, []string{string(authz.FleetRead), string(beyond)}) {
		t.Fatalf("a role granting %s is within an Auditor's ceiling", beyond)
	}
	if !access.WithinCeiling(authz.Preset(authz.Admin), []string{string(authz.FleetRead), string(beyond)}) {
		t.Fatal("a complete grantable role is outside the Admin ceiling")
	}
	if access.WithinCeiling(authz.Preset(authz.Admin), []string{string(beyond)}) {
		t.Fatal("an incomplete role missing its read prerequisite passed WithinCeiling")
	}
	if access.WithinCeiling(authz.Preset(authz.Admin), []string{string(authz.FleetRead), string(authz.ScriptsManage)}) {
		t.Fatal("scripts.manage without scripts.run passed WithinCeiling")
	}
}
