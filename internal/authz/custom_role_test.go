package authz_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// The custom role value is a stored role, never a preset: no preset path,
// role validation or role-keyed predicate may accept it.
func TestCustomRoleIsNotAPreset(t *testing.T) {
	if authz.Custom != "custom" {
		t.Fatalf("Custom = %q, want the stored value custom", authz.Custom)
	}
	if authz.ValidRole(authz.Custom) || authz.CanIssueAgentGrant(authz.Custom) || len(authz.Capabilities(authz.Custom)) != 0 || len(authz.Preset(authz.Custom).Values()) != 0 {
		t.Fatal("custom role is accepted as a preset")
	}
	for _, name := range authz.SessionCapabilityNames() {
		if authz.Allows(authz.Custom, authz.Capability(name)) {
			t.Errorf("Allows(custom, %s) is true", name)
		}
	}
}

func TestCustomRoleSetIsTheStoredSetWithinGrantable(t *testing.T) {
	stored := []string{
		string(authz.FleetRead), string(authz.ReportsRead), string(authz.FleetRead),
		string(authz.AccessMutate), string(authz.DeviceSecretsReveal), string(authz.FleetConfigApply),
		string(authz.ManageAuthenticators), string(authz.ApproveDeviceEnrollment), "invented.capability", "", "FLEET.READ",
	}
	got := authz.CustomRoleSet(stored).Values()
	want := []authz.Capability{authz.FleetRead, authz.ReportsRead}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("CustomRoleSet = %v, want %v", got, want)
	}
	all := make([]string, 0)
	for _, capability := range authz.Grantable().Values() {
		all = append(all, string(capability))
	}
	if got := authz.CustomRoleSet(all).Values(); len(got) != len(authz.Grantable().Values()) {
		t.Fatalf("the whole grantable vocabulary resolves to %v", got)
	}
	if len(authz.CustomRoleSet(nil).Values()) != 0 {
		t.Fatal("an empty stored set grants something")
	}
}
