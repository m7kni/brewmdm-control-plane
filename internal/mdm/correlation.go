package mdm

import (
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/osversion"
)

const (
	CorrelationVerified     = "verified"
	CorrelationHigh         = "high"
	CorrelationUncorrelated = "uncorrelated"
	CorrelationConflict     = "conflict"
)

// DeviceIdentity is MDM-provided identity metadata. It remains separate from
// agent facts until CorrelateAgentDevices emits an explicit result.
type DeviceIdentity struct {
	DeviceChannelID string
	SerialNumber    string
	ModelIdentifier string
	OperatingSystem string
	OSVersion       string
	// UserEnrollment marks a channel keyed by an EnrollmentID. Such a device is
	// personally owned: it has no serial or UDID to join on and correlation
	// never promotes it to an owned device.
	UserEnrollment bool
}

type AgentDeviceIdentity struct {
	DeviceID        uuid.UUID
	SerialNumber    string
	ModelIdentifier string
	OperatingSystem string
	OSVersion       string
	Incompatible    bool
}

type AgentDeviceCorrelation struct {
	DeviceChannelID string
	AgentDeviceID   uuid.UUID
	Status          string
	Confidence      string
}

// CorrelateAgentDevices is the read-only MDM provider application of the
// external-device-metadata correlation contract. Automatic high confidence
// requires one complete, normalized four-field tuple on each side: serial,
// model, operating system, and OS version, where 27.3 and 27.3.0 are the same
// version. A serial alone is never enough.
// Explicit bindings can produce verified only when the same complete tuple
// still agrees. A User Enrollment device is never correlated, however complete
// its tuple, and never counts toward another device's tuple. This function
// cannot update agent ownership.
func CorrelateAgentDevices(devices []DeviceIdentity, agents []AgentDeviceIdentity, bindings map[string]uuid.UUID) []AgentDeviceCorrelation {
	deviceCounts := make(map[string]int, len(devices))
	agentByTuple := make(map[string][]AgentDeviceIdentity, len(agents))
	for _, device := range devices {
		if device.UserEnrollment {
			continue
		}
		if tuple, ok := identityTuple(device.SerialNumber, device.ModelIdentifier, device.OperatingSystem, device.OSVersion); ok {
			deviceCounts[tuple]++
		}
	}
	for _, agent := range agents {
		if agent.DeviceID == uuid.Nil || agent.Incompatible {
			continue
		}
		if tuple, ok := identityTuple(agent.SerialNumber, agent.ModelIdentifier, agent.OperatingSystem, agent.OSVersion); ok {
			agentByTuple[tuple] = append(agentByTuple[tuple], agent)
		}
	}
	results := make([]AgentDeviceCorrelation, 0, len(devices))
	for _, device := range devices {
		result := AgentDeviceCorrelation{DeviceChannelID: device.DeviceChannelID, Status: CorrelationUncorrelated, Confidence: "none"}
		if device.UserEnrollment {
			results = append(results, result)
			continue
		}
		tuple, complete := identityTuple(device.SerialNumber, device.ModelIdentifier, device.OperatingSystem, device.OSVersion)
		if !complete {
			results = append(results, result)
			continue
		}
		candidates := agentByTuple[tuple]
		if binding, bound := bindings[device.DeviceChannelID]; bound {
			// A second report cannot displace the bound, matching agent.
			if deviceCounts[tuple] == 1 && slices.ContainsFunc(candidates, func(a AgentDeviceIdentity) bool { return a.DeviceID == binding }) {
				result.AgentDeviceID, result.Status, result.Confidence = binding, CorrelationVerified, "verified"
			} else if len(candidates) > 0 || deviceCounts[tuple] > 1 {
				result.Status = CorrelationConflict
			}
			results = append(results, result)
			continue
		}
		if deviceCounts[tuple] == 1 && len(candidates) == 1 {
			result.AgentDeviceID, result.Status, result.Confidence = candidates[0].DeviceID, CorrelationHigh, "high"
		} else if deviceCounts[tuple] > 1 || len(candidates) > 1 {
			result.Status = CorrelationConflict
		}
		results = append(results, result)
	}
	return results
}

func identityTuple(serial, model, operatingSystem, version string) (string, bool) {
	serial = strings.ToUpper(strings.TrimSpace(serial))
	model = strings.TrimSpace(model)
	operatingSystem = strings.ToLower(strings.TrimSpace(operatingSystem))
	version = osversion.Canonical(strings.TrimSpace(version))
	if serial == "" || model == "" || operatingSystem == "" || version == "" {
		return "", false
	}
	return serial + "\x00" + model + "\x00" + operatingSystem + "\x00" + version, true
}
