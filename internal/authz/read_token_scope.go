package authz

// Read-token scopes name the only capabilities a scoped read grant can satisfy.
const (
	FleetReadScope           = "fleet:read"
	VulnerabilitiesReadScope = "vulnerabilities:read"
	PolicyReadScope          = "policy:read"
)

// CapabilityForReadScope maps a persisted API-token read scope to its one
// capability. Other token scopes do not confer read-grant authority.
func CapabilityForReadScope(scope string) (Capability, bool) {
	switch scope {
	case FleetReadScope:
		return FleetRead, true
	case VulnerabilitiesReadScope:
		return VulnerabilitiesRead, true
	case PolicyReadScope:
		return PolicyRead, true
	default:
		return "", false
	}
}
