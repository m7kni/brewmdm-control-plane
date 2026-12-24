package adminapi

import "github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"

// AvailabilityIndexLimits are shared with the standalone release generator.
type AvailabilityIndexLimits = availabilityindex.Limits

func AvailabilityIndexLimitsV1() (AvailabilityIndexLimits, error) {
	return availabilityindex.LimitsV1()
}
