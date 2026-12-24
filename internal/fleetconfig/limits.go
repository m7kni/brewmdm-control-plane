package fleetconfig

import adminapi "github.com/m7kni/brewmdm-control-plane/api"

// Embedded authorities are immutable for the process. Cache their validated
// scalar copies once rather than reparsing JSON for every lexical token.
var fleetBounds, fleetBoundsErr = adminapi.FleetConfigLimitsV1()
var displayBounds, displayBoundsErr = adminapi.LimitsV1()

func boundsAvailable() bool { return fleetBoundsErr == nil && displayBoundsErr == nil }

// addWithin checks before addition, including metadata sums. The source's
// current values are small, but widening one authority cannot introduce wrap.
func addWithin(total, value, maximum uint64) (uint64, bool) {
	if total > maximum || value > maximum-total {
		return 0, false
	}
	return total + value, true
}
