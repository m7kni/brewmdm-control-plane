package standingprofile

import (
	"maps"
	"slices"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

var (
	macExclusions = payloadExclusions("macOS")
	iosExclusions = payloadExclusions("iOS")
)

// PayloadExclusions returns read-only lists of payload types that disqualify
// a standing profile from delivery to macOS and iOS respectively.
func PayloadExclusions() (macOS, iOS []string) {
	return macExclusions, iosExclusions
}

func payloadExclusions(os string) []string {
	excluded := make(map[string]struct{})
	for _, item := range schema.Items {
		if item.Family == schema.FamilyProfile && item.Path == "" && schema.ProfilePayloadUnavailableOnOS(item.Name, os) {
			excluded[item.Name] = struct{}{}
		}
	}
	return slices.Sorted(maps.Keys(excluded))
}
