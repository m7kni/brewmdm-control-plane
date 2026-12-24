// Package observation reads what an MDM InstalledApplicationList answer says
// about a package catalogue item. It is below both the catalogue and the MDM
// command queue: the queue records a self-service confirmation while it
// settles an answer, and cannot import the catalogue service, which reaches
// the endpoint and device group packages above it.
package observation

import (
	"strconv"
	"strings"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applist"
)

// CompareVersions compares two dotted integer versions with the same number
// of components: -1, 0 or 1. Anything else is incomparable (2).
func CompareVersions(observed, desired string, limits Limits) int {
	left, right := strings.Split(observed, "."), strings.Split(desired, ".")
	if len(left) != len(right) {
		return 2
	}
	return compareComponents(left, right, limits)
}

// CompareAssignmentVersions compares dotted integers for standing assignments,
// treating missing trailing components as zero. Its result uses the same
// ordering and incomparable value as CompareVersions.
func CompareAssignmentVersions(observed, desired string, limits Limits) int {
	return compareComponents(strings.Split(observed, "."), strings.Split(desired, "."), limits)
}

func compareComponents(left, right []string, limits Limits) int {
	count := max(len(left), len(right))
	if count > limits.VersionComponents {
		return 2
	}
	result := 0
	for index := range count {
		a, errA := componentAt(left, index, limits.VersionComponentDigits)
		b, errB := componentAt(right, index, limits.VersionComponentDigits)
		if errA != nil || errB != nil {
			return 2
		}
		if result == 0 && a != b {
			result = 1
			if a < b {
				result = -1
			}
		}
	}
	return result
}

func componentAt(components []string, index, digits int) (uint64, error) {
	if index >= len(components) {
		return 0, nil
	}
	return versionComponent(components[index], digits)
}

func versionComponent(text string, digits int) (uint64, error) {
	if text == "" || len(text) > digits || strings.TrimLeft(text, "0123456789") != "" {
		return 0, strconv.ErrSyntax
	}
	return strconv.ParseUint(text, 10, 64)
}

// ObserveApplication reads one InstalledApplicationList answer for bundle,
// comparing only the item's selected version field. A settled entry carrying
// a value is an observation; an entry still installing, two settled entries
// with different values, or an entry without the field is unknown. So is a
// missing bundle in a list with a malformed row; see installedRow.
func ObserveApplication(raw []byte, bundle, versionField string, maxVersionBytes int, known ...Release) (state, version string) {
	state, version, _ = ObserveAssignmentApplication(raw, bundle, versionField, maxVersionBytes, known...)
	return state, version
}

// ObserveAssignmentApplication also reports conflicting values for the
// selected field, so an assignment can distinguish those from missing evidence.
func ObserveAssignmentApplication(raw []byte, bundle, versionField string, maxVersionBytes int, known ...Release) (state, version string, ambiguous bool) {
	return ReadInstalledList(raw).Observe(bundle, versionField, maxVersionBytes, known...)
}

// InstalledList is one decoded InstalledApplicationList answer, for a caller
// that asks it about several apps.
type InstalledList struct {
	items    []any
	readable bool
}

func ReadInstalledList(raw []byte) InstalledList {
	items, ok := installedRows(raw)
	return InstalledList{items: applist.WithoutPlaceholders(items), readable: ok}
}

// Observe is ObserveAssignmentApplication for one app of the list.
func (list InstalledList) Observe(bundle, versionField string, maxVersionBytes int, known ...Release) (state, version string, ambiguous bool) {
	key := "ShortVersion"
	if versionField == "CFBundleVersion" {
		key = "Version"
	}
	if !list.readable {
		return "unknown", "", false
	}
	found, unclear := false, false
	for _, element := range list.items {
		application, identifier, refusal := installedRow(element)
		if application == nil {
			return "unknown", "", false
		}
		if refusal != "" {
			unclear = true
			continue
		}
		if identifier != bundle {
			continue
		}
		if !applist.Settled(application) {
			return "unknown", "", false
		}
		value, _ := application[key].(string)
		if value == "" || len(value) > maxVersionBytes {
			return "unknown", "", false
		}
		if short, _ := application["ShortVersion"].(string); key == "Version" && short == value {
			build, err := listedBuild(bundle, value, known)
			if err != nil {
				return "unknown", "", false
			}
			value = build
		}
		if found && value != version {
			return "unknown", "", true
		}
		found, version = true, value
	}
	switch {
	case found:
		return "reported", version, false
	case unclear:
		// A row that names no app could be this one.
		return "unknown", "", false
	}
	return "absent", "", false
}
