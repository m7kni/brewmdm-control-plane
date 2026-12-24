package agentrollout

import (
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/micromdm/plist"
)

// profileIdentifier names the one profile this package installs on a Mac.
// Installing it again replaces it, so a new token, or none, takes the place of
// the last. Its prefix is reserved: no operator profile can use it.
const profileIdentifier = "app.brewmdm.agent-enrolment"

const (
	profileUUID = "6E0F7A55-2B0C-4C0B-9E36-0D3C5B1B7A41"
	payloadUUID = "B2C6A0F1-7D54-4E0A-8B7E-5A0E9C41D3F2"
)

// preferenceDomain is the agent build's own managed preferences domain.
func preferenceDomain(variant updatevariant.Variant) string {
	if variant == updatevariant.Test {
		return "uk.brewmdm.daemon"
	}
	return "app.brewmdm.daemon"
}

// enrolmentProfile is the managed preferences profile that tells the agent
// which server to enrol with and, when token is not empty, hands it a one-time
// enrolment token.
func enrolmentProfile(variant updatevariant.Variant, origin, approvalOrigin, token string) ([]byte, error) {
	enrolment := map[string]any{"origin": origin}
	if approvalOrigin != "" {
		enrolment["approvalOrigin"] = approvalOrigin
	}
	if token != "" {
		enrolment["token"] = token
	}
	return plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadScope": "System",
		"PayloadIdentifier": profileIdentifier, "PayloadUUID": profileUUID,
		"PayloadDisplayName": "BrewMDM agent enrolment",
		"PayloadDescription": "Enrols the BrewMDM agent on this Mac.",
		"PayloadContent": []any{map[string]any{
			"PayloadType": preferenceDomain(variant), "PayloadVersion": 1,
			"PayloadIdentifier": profileIdentifier + ".settings", "PayloadUUID": payloadUUID,
			"PayloadDisplayName": "BrewMDM agent enrolment",
			"ManagedEnrollment":  enrolment,
		}},
	})
}

func installProfileCommand(commandUUID string, profile []byte) ([]byte, error) {
	return plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "InstallProfile", "Payload": profile}})
}

func removeProfileCommand(commandUUID string) ([]byte, error) {
	return plist.Marshal(map[string]any{"CommandUUID": commandUUID, "Command": map[string]any{"RequestType": "RemoveProfile", "Identifier": profileIdentifier}})
}
