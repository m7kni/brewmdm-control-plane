package benchmark

import (
	"crypto/sha256"
	"sync"
)

// shippedProfiles holds the digest of each configuration that BrewMDM ships.
var shippedProfiles = sync.OnceValue(func() map[[sha256.Size]byte]struct{} {
	releases, _ := Published()
	digests := make(map[[sha256.Size]byte]struct{}, len(releases))
	for _, release := range releases {
		if raw, err := release.Revision.Profile(release.Title); err == nil {
			digests[sha256.Sum256(raw)] = struct{}{}
		}
	}
	return digests
})

// IsShippedProfile reports whether raw is exactly the configuration of a
// benchmark that BrewMDM ships. The console assigns one by sending its bytes, so
// this tells it from a profile that somebody wrote.
func IsShippedProfile(raw []byte) bool {
	_, ok := shippedProfiles()[sha256.Sum256(raw)]
	return ok
}
