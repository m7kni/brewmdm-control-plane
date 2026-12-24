package authz

// CapabilitySet is a resolved authority set, not the browser projection. Its
// zero value grants nothing; callers cannot mutate a preset through a copy.
type CapabilitySet struct {
	held map[Capability]struct{}
}

func (set CapabilitySet) Has(capability Capability) bool {
	_, ok := set.held[capability]
	return ok
}

// Preset resolves fixed-role authority, including the retained server-only
// atoms. Recovery authority is deliberately absent from every ordinary preset.
func Preset(role Role) CapabilitySet {
	set := CapabilitySet{held: make(map[Capability]struct{})}
	for _, capability := range Capabilities(role) {
		set.held[capability] = struct{}{}
	}
	for _, capability := range []Capability{ApproveDeviceEnrollment} {
		if Allows(role, capability) {
			set.held[capability] = struct{}{}
		}
	}
	return set
}

// SingleCapability projects the authority admitted for one delegated operation.
func SingleCapability(capability Capability) CapabilitySet {
	if !ValidCapability(capability) {
		return CapabilitySet{}
	}
	return CapabilitySet{held: map[Capability]struct{}{capability: {}}}
}
