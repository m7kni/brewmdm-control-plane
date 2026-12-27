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
		string(authz.AccessMutate), string(authz.MDMRemoteOperations), string(authz.FleetConfigApply),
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

func TestSavedCheckRequiresBothRunRightsAndCommandRead(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		stored                 []authz.Capability
		valid, ordinary, saved bool
	}{
		{[]authz.Capability{authz.CommandsRead, authz.CommandsRun}, true, true, false},
		{[]authz.Capability{authz.CommandsRead, authz.VettedCommandsRun}, false, false, false},
		{[]authz.Capability{authz.CommandsRun, authz.VettedCommandsRun}, false, false, false},
		{[]authz.Capability{authz.CommandsRead, authz.CommandsRun, authz.VettedCommandsRun}, true, true, true},
	} {
		if err := authz.CheckImplications(tc.stored); (err == nil) != tc.valid {
			t.Errorf("saving %v: %v, want valid = %t", tc.stored, err, tc.valid)
		}
		var names []string
		for _, c := range tc.stored {
			names = append(names, string(c))
		}
		got := authz.EffectiveCustomRoleSet(names)
		if got.Has(authz.CommandsRun) != tc.ordinary || got.Has(authz.VettedCommandsRun) != tc.saved || got.Has(authz.VettedCommandsManage) {
			t.Errorf("stored %v: effective rights %v", tc.stored, got.Values())
		}
	}
}

func TestEffectiveCustomRoleSetDropsMissingPrerequisites(t *testing.T) {
	// Issue #84 AC1/AC4: incomplete roles missing read prerequisites convey no
	// newly delegated capability, including transitive scripts.manage chains.
	cases := []struct {
		name   string
		stored []string
		want   []authz.Capability
	}{
		{"scripts.manage without scripts.run", []string{string(authz.FleetRead), string(authz.ScriptsManage)}, []authz.Capability{authz.FleetRead}},
		{"scripts.manage without fleet.read", []string{string(authz.ScriptsRun), string(authz.ScriptsManage)}, nil},
		{"scripts.manage complete", []string{string(authz.FleetRead), string(authz.ScriptsRun), string(authz.ScriptsManage)}, []authz.Capability{authz.FleetRead, authz.ScriptsManage, authz.ScriptsRun}},
		{"software.manage without fleet.read", []string{string(authz.SoftwareManage)}, nil},
		{"device-secrets.reveal without fleet.read", []string{string(authz.DeviceSecretsReveal)}, nil},
		{"device.commands.cancel without fleet.read", []string{string(authz.MDMCommandsCancel)}, nil},
		{"diagnostics.manage without fleet.read", []string{string(authz.DiagnosticsManage)}, nil},
		{"all six newly delegated with fleet.read", []string{
			string(authz.FleetRead), string(authz.ScriptsRun), string(authz.ScriptsManage),
			string(authz.SoftwareManage), string(authz.DeviceSecretsReveal),
			string(authz.MDMCommandsCancel), string(authz.DiagnosticsManage),
		}, []authz.Capability{
			authz.DeviceSecretsReveal, authz.MDMCommandsCancel, authz.DiagnosticsManage,
			authz.FleetRead, authz.ScriptsManage, authz.ScriptsRun, authz.SoftwareManage,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := authz.EffectiveCustomRoleSet(tc.stored).Values()
			if len(got) != len(tc.want) {
				t.Fatalf("EffectiveCustomRoleSet(%v) = %v, want %v", tc.stored, got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Fatalf("EffectiveCustomRoleSet(%v) = %v, want %v", tc.stored, got, tc.want)
				}
			}
		})
	}
}
