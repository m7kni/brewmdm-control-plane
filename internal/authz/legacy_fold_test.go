package authz_test

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// Retired vocabulary must fail closed even for Owner. Recovery authority must
// not leak through the general-session preset while its dedicated scope lives.
func TestLegacyFoldRejectsRetiredAndRecoveryGeneralAuthority(t *testing.T) {
	for _, name := range []authz.Capability{"view_inventory", "manage_users", "activate_policy", "manage_policy", "policy.terms.manage", "view_audit"} {
		if authz.ValidCapability(name) || authz.AllowsSession(authz.GeneralSession, name) {
			t.Errorf("retired capability %q remains valid", name)
		}
		for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
			if authz.Allows(role, name) || authz.Preset(role).Has(name) {
				t.Errorf("%s retained retired capability %q", role, name)
			}
		}
	}
	if authz.AllowsSession(authz.SessionScope("recovery"), authz.ManageAuthenticators) {
		t.Error("recovery scope admits a capability")
	}
	if authz.AllowsSession(authz.GeneralSession, authz.ManageAuthenticators) {
		t.Error("general scope admits the retired authenticator capability")
	}
	for _, role := range []authz.Role{authz.Owner, authz.Admin, authz.Operator, authz.Auditor} {
		if authz.Allows(role, authz.ManageAuthenticators) || authz.Preset(role).Has(authz.ManageAuthenticators) {
			t.Errorf("%s carries recovery-only authority in its ordinary preset", role)
		}
		if !authz.Preset(role).Has(authz.FleetRead) {
			t.Errorf("%s lost inventory reads", role)
		}
		want := role == authz.Owner || role == authz.Admin
		if authz.Preset(role).Has(authz.AccessMutate) != want {
			t.Errorf("%s user/credential authority drifted", role)
		}
		if authz.AllowsSession(authz.SessionScope("recovery"), authz.AccessMutate) {
			t.Error("recovery widened to user administration")
		}
	}
}
