package posture

import (
	"errors"

	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// Gate names one key of the generated Apple schema: the report a rule's fact
// comes from. Path is empty for a status item or a whole payload.
type Gate struct {
	Family mdmschema.Family
	Name   string
	Path   string
}

// refuses reports whether Apple's schema marks the key unavailable for User
// Enrollment on this target. Only that refusal makes a rule not applicable.
// Every other refusal (an unknown or contradictory target, an OS floor, a
// supervision requirement) leaves the rule applicable: a device that cannot
// report is a gap, which must stay visible as unknown or stale, never be
// folded into a rule that does not count.
func (gate Gate) refuses(target mdmschema.Target) bool {
	return errors.Is(mdmschema.ValidateKey(gate.Family, gate.Name, gate.Path, target), mdmschema.ErrUserEnrollmentForbidden)
}

// NotApplicableRules returns the IDs of the policy's rules whose gate Apple's
// schema refuses for the target's User Enrollment limits.
func NotApplicableRules(policy Policy, target mdmschema.Target) []string {
	var inapplicable []string
	for _, rule := range policy.Rules {
		if rule.Gate != nil && rule.Gate.refuses(target) {
			inapplicable = append(inapplicable, rule.ID)
		}
	}
	return inapplicable
}
