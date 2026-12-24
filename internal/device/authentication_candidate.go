package device

import (
	"encoding/json"

	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// DecodeAuthenticationCandidate dispatches only on the explicit schema tag.
// The generated decoders retain all wire validation (including duplicate keys).
// The returned identity and set never replace the original bytes used for proof.
func DecodeAuthenticationCandidate(raw []byte) (deviceauthv2.ReaderCapabilityCandidateV1, error) {
	invalid := deviceauthv2.ErrInvalidProtocol
	if len(raw) == 0 || uint64(len(raw)) > deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes {
		return deviceauthv2.ReaderCapabilityCandidateV1{}, invalid
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || object == nil {
		return deviceauthv2.ReaderCapabilityCandidateV1{}, invalid
	}
	tag, present := object["schemaId"]
	if !present {
		return deviceauthv2.DecodeReaderCapabilityCandidateV1(raw)
	}
	var schemaID string
	if err := json.Unmarshal(tag, &schemaID); err != nil {
		return deviceauthv2.ReaderCapabilityCandidateV1{}, invalid
	}
	switch schemaID {
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV2:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV2(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV3:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV3(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV4:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV4(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV5:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV5(raw)
		if err != nil || !deviceauthority.AdmitsVersionLockReaderSet(candidate.ReaderCapabilities) {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, invalid
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV11:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV11(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV10:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV10(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV9:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV9(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV8:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV8(raw)
		if err != nil {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, err
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	case deviceauthv2.ReaderCapabilityCandidateSchemaIDV6:
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV6(raw)
		if err != nil || !admitsLocalHomebrewWritesReaderSet(candidate.ReaderCapabilities) {
			return deviceauthv2.ReaderCapabilityCandidateV1{}, invalid
		}
		return deviceauthv2.ReaderCapabilityCandidateV1{DeviceID: candidate.DeviceID, KeyID: candidate.KeyID, ReaderCapabilities: candidate.ReaderCapabilities}, nil
	default:
		return deviceauthv2.ReaderCapabilityCandidateV1{}, invalid
	}
}

// The v6 codec owns strict order and shape. Admit only readers that have a
// v9 projection, without adding any capabilities to the presented set.
func admitsLocalHomebrewWritesReaderSet(set []string) bool {
	local := false
	for _, reader := range set {
		switch reader {
		case deviceauthv2.LocalHomebrewWritesReaderCapabilityV1:
			local = true
		case deviceauthv2.ManagedScriptsReaderCapabilityV2,
			deviceauthv2.UpgradeSafetyReaderCapabilityV1,
			deviceauthv2.VersionCeilingsEnforcementCapabilityV1,
			versionlock.VisibilityCapabilityV1:
		default:
			return false
		}
	}
	return local
}
