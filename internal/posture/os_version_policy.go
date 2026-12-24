package posture

import (
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

const osCurrentRule = "os-current"

// OSVersionBounds is an optional inclusive range for a policy's os-current check.
// With neither bound set, the check uses the catalogue and platform update delay.
type OSVersionBounds struct {
	MinimumOSVersion string `json:"minimumOSVersion,omitempty"`
	MaximumOSVersion string `json:"maximumOSVersion,omitempty"`
}

func (rule Rule) usesOSCatalogue() bool {
	return rule.osBounds.MinimumOSVersion == "" || rule.alsoRequiresOSCurrency
}

func (bounds OSVersionBounds) validOSVersionBounds(selectsOSCheck bool, maxChars uint64) bool {
	minVersion, maxVersion := bounds.MinimumOSVersion, bounds.MaximumOSVersion
	if minVersion == "" && maxVersion == "" {
		return true
	}
	if !selectsOSCheck || uint64(len(minVersion)) > maxChars || uint64(len(maxVersion)) > maxChars || !updateenforcement.ValidVersion(minVersion) {
		return false
	}
	if maxVersion == "" {
		return true
	}
	order, err := updateenforcement.CompareVersions(minVersion, maxVersion)
	return err == nil && order <= 0
}

// intersect keeps the strongest requirement at each end. Disjoint ranges
// are carried as such: no reported version can satisfy both policies.
func (bounds OSVersionBounds) intersect(other OSVersionBounds) OSVersionBounds {
	if minVersion := other.MinimumOSVersion; minVersion != "" {
		if order, err := updateenforcement.CompareVersions(minVersion, bounds.MinimumOSVersion); bounds.MinimumOSVersion == "" || (err == nil && order > 0) {
			bounds.MinimumOSVersion = minVersion
		}
	}
	if maxVersion := other.MaximumOSVersion; maxVersion != "" {
		if order, err := updateenforcement.CompareVersions(maxVersion, bounds.MaximumOSVersion); bounds.MaximumOSVersion == "" || (err == nil && order < 0) {
			bounds.MaximumOSVersion = maxVersion
		}
	}
	return bounds
}

// fixedOSFailureSince examines each violated bound, not just the strictest
// range shown in the verdict. A weaker requirement may have failed earlier.
// The caller supplies a fresh, readable report.
func fixedOSFailureSince(policies []CheckPolicyRef, report OSVersionFact, now time.Time) (time.Time, error) {
	var first time.Time
	for _, policy := range policies {
		for _, bound := range []struct {
			version string
			since   time.Time
			minimum bool
		}{
			{policy.MinimumOSVersion, policy.minimumSince, true},
			{policy.MaximumOSVersion, policy.maximumSince, false},
		} {
			if bound.version == "" {
				continue
			}
			order, err := updateenforcement.CompareVersions(report.Version, bound.version)
			if err != nil {
				return time.Time{}, err
			}
			if (bound.minimum && order >= 0) || (!bound.minimum && order <= 0) {
				continue
			}
			if bound.since.IsZero() || bound.since.After(now) {
				return time.Time{}, errors.New("posture fixed OS bound has no effective revision time")
			}
			at := bound.since
			if report.ObservedAt.After(at) {
				at = report.ObservedAt
			}
			if first.IsZero() || at.Before(first) {
				first = at
			}
		}
	}
	return first, nil
}

func boundedOSObservation(version *OSVersionFact, bounds OSVersionBounds) []Observation {
	if version == nil {
		return nil
	}
	observation := Observation{Fact: FactOSCurrent, Source: SourceOSObservation, ObservedAt: version.ObservedAt.UTC()}
	minOrder, err := updateenforcement.CompareVersions(version.Version, bounds.MinimumOSVersion)
	if err != nil {
		return []Observation{observation}
	}
	maxOrder := 0
	if bounds.MaximumOSVersion != "" {
		maxOrder, err = updateenforcement.CompareVersions(version.Version, bounds.MaximumOSVersion)
		if err != nil {
			return []Observation{observation}
		}
	}
	observation.Valid = true
	observation.Value = minOrder >= 0 && maxOrder <= 0
	observation.OSVersion = version.Version
	return []Observation{observation}
}
