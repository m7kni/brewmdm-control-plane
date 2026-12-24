package softwareupdate

import (
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// LatestDeviceGroup identifies the explicit device group of a policy. The
// existing cohort key is also the policy key: a role name or a group UUID.
func LatestDeviceGroup(key string) bool {
	return canonicalid.Valid(key)
}

// ValidLatestScope accepts a default role cohort or a canonical device group key.
func ValidLatestScope(key string) bool {
	return knownLatestRole(key) || LatestDeviceGroup(key)
}

// LatestPublicationRoles preserves the default role restriction. For a device
// group the resolved link supplies membership; the normal publication selector
// still requires a current issued profile, fresh facts and Apple support.
func LatestPublicationRoles(key string) []string {
	if LatestDeviceGroup(key) {
		return []string{}
	}
	return []string{key}
}
