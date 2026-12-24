package authz

import "testing"

// A plan from Git shows each console setting's value in force, so whoever may
// plan must be allowed to read the settings. If this fails, hide those values
// from a planner who may not.
func TestEveryFleetConfigPlannerMayReadSettings(t *testing.T) {
	t.Parallel()
	for _, role := range []Role{Owner, Admin, Operator, Auditor} {
		if Allows(role, FleetConfigPlan) && !Allows(role, GovernanceRead) {
			t.Errorf("%s may plan but may not read settings", role)
		}
	}
	if Grantable().Has(FleetConfigPlan) {
		t.Error("a custom role may plan without the right to read settings")
	}
}
