package pkgcatalogue

import "testing"

// A claim ends for a change that was seen, and never because evidence only grew
// old. No claim has nothing to end.
func TestTitleClaimsEndOnlyForAChange(t *testing.T) {
	t.Parallel()
	limits, err := LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	target, newer := "160", "170"
	consent := rolloutConsent{publication: 2, target: target}
	active := titleClaims{publication: 2, state: "active"}
	installed := rolloutState{observed: "managed", version: &target}
	for name, test := range map[string]struct {
		claims  titleClaims
		state   rolloutState
		refusal string
		want    bool
	}{
		"no claim":                    {titleClaims{}, rolloutState{observed: "absent"}, RolloutTitleManagedElsewhere, false},
		"nothing changed":             {active, installed, "", false},
		"the inventory grew old":      {active, installed, RolloutInventoryRequired, false},
		"already stopping":            {titleClaims{publication: 2, state: "stopping"}, installed, "", true},
		"another publication":         {titleClaims{publication: 1, state: "active"}, installed, "", true},
		"another route":               {active, installed, RolloutTitleManagedElsewhere, true},
		"someone else's patcher":      {active, rolloutState{observed: "independent", version: &newer}, RolloutIndependentInstallation, true},
		"the patcher has gone":        {active, rolloutState{observed: "absent"}, "", true},
		"another patcher version":     {active, rolloutState{observed: "managed", version: &newer}, "", true},
		"a version that is not known": {active, rolloutState{observed: "managed"}, "", false},
	} {
		if got := test.claims.mustEnd(test.state, consent, test.refusal, limits); got != test.want {
			t.Errorf("%s: must end = %v, want %v", name, got, test.want)
		}
	}
}
