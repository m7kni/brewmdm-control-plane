package pkgcatalogue

import "github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"

// Limits are the catalogue's numeric bounds (see observation.Limits).
type Limits = observation.Limits

// LimitsV1 reads the embedded limits file strictly.
func LimitsV1() (Limits, error) { return observation.LimitsV1() }
