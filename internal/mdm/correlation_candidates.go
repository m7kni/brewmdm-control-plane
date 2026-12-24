package mdm

import "github.com/google/uuid"

// CorrelationCandidates lists the active agents a person may choose between.
// The full identity must belong to one MDM channel. Multiple matching agents
// can be distinguished by a person, never by the automatic matcher.
func CorrelationCandidates(devices []DeviceIdentity, agents []AgentDeviceIdentity) map[string][]uuid.UUID {
	channels := make(map[string]string, len(devices))
	for _, device := range devices {
		if device.UserEnrollment {
			continue
		}
		tuple, ok := identityTuple(device.SerialNumber, device.ModelIdentifier, device.OperatingSystem, device.OSVersion)
		if !ok {
			continue
		}
		if _, exists := channels[tuple]; exists {
			channels[tuple] = ""
		} else {
			channels[tuple] = device.DeviceChannelID
		}
	}
	result := make(map[string][]uuid.UUID)
	for _, agent := range agents {
		if agent.Incompatible || agent.DeviceID == uuid.Nil {
			continue
		}
		tuple, ok := identityTuple(agent.SerialNumber, agent.ModelIdentifier, agent.OperatingSystem, agent.OSVersion)
		if channel := channels[tuple]; ok && channel != "" {
			result[channel] = append(result[channel], agent.DeviceID)
		}
	}
	return result
}
