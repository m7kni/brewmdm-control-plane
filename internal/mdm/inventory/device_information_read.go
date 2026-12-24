package inventory

import (
	"encoding/json"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Storage inventory paths name the same stored DeviceInformation answers in
// the enrolment record and agentless rules.
const (
	DeviceNamePath        = "DeviceInformation/QueryResponses/DeviceName"
	DeviceCapacityPath    = "DeviceInformation/QueryResponses/DeviceCapacity"
	AvailableCapacityPath = "DeviceInformation/QueryResponses/AvailableDeviceCapacity"
)

// StorageGigabytesSupported reports whether DeviceInformation capacity on
// this platform uses the GB unit used by the enrolment record and group rules.
// known is false when the platform or required OS version has not been learned.
func StorageGigabytesSupported(platform, version string) (supported, known bool) {
	switch platform {
	case "macos":
		order, err := updateenforcement.CompareVersions(version, "12.0")
		return err == nil && order >= 0, err == nil // Earlier Macs report GiB.
	case "ios", "watchos", "visionos":
		return true, true
	case "tvos":
		return false, true // Apple does not expose either capacity key.
	default:
		return false, false
	}
}

// DecodeStorageGigabytes reads a non-negative finite capacity in Apple's
// reported GB, without converting or treating missing values as zero.
func DecodeStorageGigabytes(raw json.RawMessage) *float64 {
	var value *float64
	if err := json.Unmarshal(raw, &value); err != nil || value == nil || *value < 0 {
		return nil
	}
	return value
}
