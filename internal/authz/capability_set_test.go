package authz_test

import (
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"testing"
)

// The fold retains the enrolment atom outside the console projection.
// Audit reads are projected; recovery authority is not an ordinary preset.
func TestPresetRetainsOnlyAdmittedLegacyAuthority(t *testing.T) {
	capabilities := []authz.Capability{authz.FleetRead, authz.AuditRead, authz.AccessMutate, authz.ManageAuthenticators, authz.ApproveDeviceEnrollment}
	for _, tc := range []struct {
		role authz.Role
		want []bool
	}{
		{authz.Owner, []bool{true, true, true, false, true}},
		{authz.Admin, []bool{true, true, true, false, false}},
		{authz.Operator, []bool{true, false, false, false, false}},
		{authz.Auditor, []bool{true, true, false, false, false}},
		{authz.Role("custom"), []bool{false, false, false, false, false}},
	} {
		set := authz.Preset(tc.role)
		for i, capability := range capabilities {
			if got := set.Has(capability); got != tc.want[i] {
				t.Errorf("Preset(%q).Has(%q)=%t, want %t", tc.role, capability, got, tc.want[i])
			}
		}
		if set.Has(authz.Capability("unknown")) {
			t.Errorf("%s preset grants unknown capability", tc.role)
		}
	}
	var empty authz.CapabilitySet
	if empty.Has(authz.FleetRead) {
		t.Fatal("zero capability set grants authority")
	}
	if authz.Preset(authz.Role("custom")).Has(authz.FleetRead) {
		t.Fatal("preset resolver enabled custom roles")
	}
}
