package authz

// Custom is the stored role value for a user who holds a custom role. It is
// not a preset: ValidRole(Custom) is false, Preset(Custom) and Allows(Custom,
// c) grant nothing. Authority for a custom role comes only from the principal
// resolver, which reads the role's stored set and passes it through
// CustomRoleSet. Kept out of authz.go, whose Role constants are the closed
// preset matrix (TestAuthorityMatrixRolesAreClosed).
const Custom Role = "custom"

// CustomRoleSet resolves a custom role's stored capability strings to the
// grantable subset. A string that is not a grantable capability (a preset-only
// or Owner-reserved name, a recovery or enrolment atom, or an unknown string)
// confers nothing; it is dropped, not refused, so one bad row cannot change
// what the rest of the set grants.
func CustomRoleSet(stored []string) CapabilitySet {
	grantable := Grantable()
	set := CapabilitySet{held: make(map[Capability]struct{}, len(stored))}
	for _, value := range stored {
		if capability := Capability(value); grantable.Has(capability) {
			set.held[capability] = struct{}{}
		}
	}
	return set
}

// EffectiveCustomRoleSet resolves a custom role's stored capabilities to the
// grantable set with every read and run prerequisite in impliedReads satisfied. An
// incomplete stored role never conveys a capability whose prerequisite is
// missing, including transitive chains such as scripts.manage -> scripts.run ->
// fleet.read.
func EffectiveCustomRoleSet(stored []string) CapabilitySet {
	set := CustomRoleSet(stored)
	for {
		changed := false
		for capability := range set.held {
			for _, required := range impliedReads[capability] {
				if !set.Has(required) {
					delete(set.held, capability)
					changed = true
					break
				}
			}
		}
		if !changed {
			return set
		}
	}
}
