package deviceauthority

import (
	"slices"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// AdmitsVersionLockReaderSet reports whether the exact ordered set is admitted
// for a control-plane V5 candidate. The lock token is always last. The wider
// wire vocabulary does not open tap trust or scripts through this candidate.
func AdmitsVersionLockReaderSet(set []string) bool {
	const (
		lock     = versionlock.VisibilityCapabilityV1
		safety   = deviceauthv2.UpgradeSafetyReaderCapabilityV1
		ceilings = deviceauthv2.VersionCeilingsEnforcementCapabilityV1
	)
	return slices.Equal(set, []string{lock}) ||
		slices.Equal(set, []string{safety, lock}) ||
		slices.Equal(set, []string{ceilings, lock}) ||
		slices.Equal(set, []string{safety, ceilings, lock})
}
