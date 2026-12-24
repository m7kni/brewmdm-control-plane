package endpoint

import (
	"encoding/json"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

// The initiation a claim began with fixes every later record. A version 2
// claim names no platform and always means macOS. A version 3 claim names its
// platform and key custody, and gets commitment v2 and receipt v2.
const (
	claimInitiationV2 int16 = 2
	claimInitiationV3 int16 = 3
)

const (
	linuxEnrollmentPlatform = "linux"
	linuxEnrollmentCustody  = "root-key-file-root-signer/v1"
)

// EnrollmentCustodyFor is the one key custody that a token or claim for this
// platform has. It is empty for a platform that cannot enrol.
func EnrollmentCustodyFor(platform string) string {
	switch platform {
	case PreauthorizedEnrollmentPlatform:
		return PreauthorizedEnrollmentDeviceCustody
	case linuxEnrollmentPlatform:
		return linuxEnrollmentCustody
	default:
		return ""
	}
}

// claimCustody is what a stored claim says about the device it is for.
type claimCustody struct {
	version           int16
	platform, custody string
}

var macOSClaimV2 = claimCustody{
	version: claimInitiationV2, platform: PreauthorizedEnrollmentPlatform,
	custody: enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody,
}

// commitmentCustody is the custody a device signs for this claim. It is empty
// for commitment v1, which has no such member.
func (claim claimCustody) commitmentCustody() string {
	if claim.version == claimInitiationV3 {
		return claim.custody
	}
	return ""
}

// requireBinding refuses a platform and prefix that do not belong to the claim.
func (claim claimCustody) requireBinding(platform, homebrewPrefix string) error {
	return enrollmentcommitment.RequireEqualCustodyV2(claim.platform, claim.custody,
		enrollmentcommitment.CustodyTripleV2{Platform: platform, DeviceIdentityCustody: claim.custody, HomebrewPrefix: homebrewPrefix})
}

// consumptionProposal is the platform and prefix a device asks to be bound to.
type consumptionProposal struct {
	platform, homebrewPrefix string
	// pair is set when the proposal is for a confirmed reader pair.
	pair enrollmentcommitment.ReaderPairProposal
}

// proposal reads the body in the revision the claim fixed. A body of another
// revision is refused, never tried as this one.
func (claim claimCustody) proposal(claimID string, raw []byte) (consumptionProposal, error) {
	if claim.version == claimInitiationV3 {
		value, err := enrollmentcommitment.DecodePlatformPrefixProposalV2(raw)
		if err != nil || value.DeviceIdentityCustody != claim.custody || claim.requireBinding(value.Platform, value.HomebrewPrefix) != nil {
			return consumptionProposal{}, ErrClaimUnavailable
		}
		return consumptionProposal{platform: value.Platform, homebrewPrefix: value.HomebrewPrefix}, nil
	}
	if claim != macOSClaimV2 {
		return consumptionProposal{}, ErrClaimUnavailable
	}
	value, err := enrollmentcommitment.DecodePlatformPrefixProposal(raw)
	if err == nil && value.Platform == claim.platform {
		return consumptionProposal{platform: value.Platform, homebrewPrefix: value.HomebrewPrefix}, nil
	}
	pair, err := enrollmentcommitment.DecodePairedProposal(raw)
	if err != nil || pair.ClaimID != claimID {
		return consumptionProposal{}, ErrClaimUnavailable
	}
	return consumptionProposal{platform: claim.platform, homebrewPrefix: "/opt/homebrew", pair: pair}, nil
}

// claimCustody says which revision, platform and custody the claim asks for.
// Only a version 3 claim names a platform, so naming one makes it version 3.
func (input PreauthorizedClaimInitiationInput) claimCustody() claimCustody {
	if input.Platform == "" && input.DeviceIdentityCustody == "" {
		return macOSClaimV2
	}
	return claimCustody{version: claimInitiationV3, platform: input.Platform, custody: input.DeviceIdentityCustody}
}

// initiationV3 is the version 3 message this input came from.
func (input PreauthorizedClaimInitiationInput) initiationV3() deviceauthv2.PreauthorisedClaimInitiationV3 {
	value := deviceauthv2.PreauthorisedClaimInitiationV3{
		MessageType:           deviceauthv2.PreauthorisedClaimInitiationV3MessageType,
		ProtocolVersion:       deviceauthv2.PreauthorisedClaimInitiationV3ProtocolVersion,
		EndpointUpdateVariant: deviceauthv2.EndpointUpdateVariantV1(input.EndpointUpdateVariant),
		ProposedDeviceName:    input.ProposedName,
		PublicKey:             input.PublicKey,
		PreAuthorization:      input.PreAuthorization,
		Platform:              input.Platform,
		DeviceIdentityCustody: input.DeviceIdentityCustody,
	}
	if input.namesMac() {
		value.SerialNumber, value.HardwareUUID = &input.SerialNumber, &input.HardwareUUID
	}
	return value
}

// validInitiation puts the input back through the strict decoder of its own
// revision, so a caller that skipped it cannot store an unchecked claim.
func (input PreauthorizedClaimInitiationInput) validInitiation() (bool, error) {
	if input.claimCustody().version == claimInitiationV3 {
		raw, err := json.Marshal(input.initiationV3())
		if err != nil {
			return false, err
		}
		_, err = deviceauthv2.DecodePreauthorisedClaimInitiationV3(raw)
		return err == nil, nil
	}
	initiation := map[string]any{
		"messageType": "preauthorized-claim-initiation", "protocolVersion": json.Number("2"),
		"endpointUpdateVariant": input.EndpointUpdateVariant, "proposedDeviceName": input.ProposedName,
		"publicKey": input.PublicKey, "preAuthorization": input.PreAuthorization,
	}
	if input.namesMac() {
		// The strict decoder refuses one without the other.
		initiation["serialNumber"], initiation["hardwareUuid"] = input.SerialNumber, input.HardwareUUID
	}
	raw, err := json.Marshal(initiation)
	if err != nil {
		return false, err
	}
	strict, err := deviceauthv2.DecodeDeviceEnrollmentTransportV2(raw)
	return err == nil && strict["messageType"] == "preauthorized-claim-initiation", nil
}
