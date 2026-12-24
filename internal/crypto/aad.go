// Package crypto owns instance-bound cryptographic domain separation. It does
// not own key custody or domain ciphertext records in Wave 0.
package crypto

import (
	"encoding/binary"
	"errors"
	"math"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

type InstanceIdentity struct{ bytes [16]byte }
type RecordIdentity struct{ bytes [16]byte }

// DEKGeneration identifies immutable plaintext-DEK material. The initial
// contract supports only one generation; adding another requires a reviewed
// data re-encryption and blind-index migration.
type DEKGeneration uint32

const InitialDEKGeneration DEKGeneration = 1

// AADPurpose is a closed, immutable purpose identifier. BuildAAD rejects the
// zero value and every value outside this package's declared vocabulary.
type AADPurpose uint8

const (
	aadPurposeInvalid AADPurpose = iota
	OrganizationDEKEnvelopeV1
	EmailIdentityBlindIndexV1
	EmailIdentityCiphertextV1
	EndpointSecretCiphertextV1
	MDMPushCredentialCiphertextV1
	MDMFileVaultEscrowKeyCiphertextV1
	MDMFileVaultPRKCiphertextV1
	MDMSealedCommandBodyCiphertextV1
	MDMADETokenCiphertextV1
	MDMADEOnboardingKeyCiphertextV1
	MDMADEOnboardingStateCiphertextV1
	MDMADEOnboardingCandidateCiphertextV1
	MDMAppsBooksTokenCiphertextV1
	MDMAppsBooksWebhookCiphertextV1
	OIDCDisplayCiphertextV1
	MDMBaselineBindingCiphertextV1
	MDMServiceCertificateChallengeCiphertextV1
	MDMDeclarationProtectedValueCiphertextV1
	MDMBetaProgrammeCiphertextV1
	MDMServiceCAKeyCiphertextV1
	MDMACMEOrderIdentifierCiphertextV1
	MDMProfileDispatchCiphertextV1
	MDMAppConfigurationCiphertextV1
	MDMEnrolmentIssuerConnectionCiphertextV1
	aadPurposeEnd // one past the closed vocabulary
)

func ParseInstanceIdentity(value string) (InstanceIdentity, error) {
	parsed, err := parseCanonicalUUID(value)
	return InstanceIdentity{bytes: parsed}, err
}

func ParseRecordIdentity(value string) (RecordIdentity, error) {
	parsed, err := parseCanonicalUUID(value)
	return RecordIdentity{bytes: parsed}, err
}

// parseCanonicalUUID is the shared identifier check with one more rule: the
// value is bound into encrypted records, so it must also carry an RFC 9562
// version and variant.
func parseCanonicalUUID(value string) ([16]byte, error) {
	id, ok := canonicalid.Parse(value)
	if !ok {
		return [16]byte{}, errors.New("identity must be a canonical lowercase UUID")
	}
	if id[6]>>4 < 1 || id[6]>>4 > 8 || id[8]&0xc0 != 0x80 {
		return [16]byte{}, errors.New("identity must be an RFC 9562 UUID")
	}
	return id, nil
}

// BuildAAD uses fixed length-prefixed frames. It binds the immutable instance,
// exact record, exact DEK generation, and exact versioned purpose without
// accepting arbitrary caller-defined purpose text.
func BuildAAD(instance InstanceIdentity, record RecordIdentity, generation DEKGeneration, purpose AADPurpose) ([]byte, error) {
	if !validIdentity(instance.bytes) || !validIdentity(record.bytes) {
		return nil, errors.New("AAD identities are invalid")
	}
	if !validDEKGeneration(generation) {
		return nil, errors.New("AAD DEK generation is invalid")
	}
	purposeValue, ok := purpose.value()
	if !ok {
		return nil, errors.New("AAD purpose is invalid")
	}
	return buildAADFrames(instance, record, generation, purposeValue), nil
}

func buildAADFrames(instance InstanceIdentity, record RecordIdentity, generation DEKGeneration, purposeValue string) []byte {
	var generationFrame [4]byte
	binary.BigEndian.PutUint32(generationFrame[:], uint32(generation))
	frames := [][]byte{
		[]byte("brewmdm.ciphertext-aad/v1"),
		instance.bytes[:],
		record.bytes[:],
		generationFrame[:],
		[]byte(purposeValue),
	}
	size := 0
	for _, frame := range frames {
		size += 4 + len(frame)
	}
	result := make([]byte, 0, size)
	var length [4]byte
	for _, frame := range frames {
		if len(frame) > math.MaxUint32 {
			panic("internal AAD frame exceeds encoding capacity")
		}
		// #nosec G115 -- the explicit capacity check above makes this conversion exact.
		binary.BigEndian.PutUint32(length[:], uint32(len(frame)))
		result = append(result, length[:]...)
		result = append(result, frame...)
	}
	return result
}

func (purpose AADPurpose) value() (string, bool) {
	switch purpose {
	case OrganizationDEKEnvelopeV1:
		return "brewmdm.organization-dek-envelope/v1", true
	case EmailIdentityBlindIndexV1:
		return "brewmdm.email-identity-blind-index/v1", true
	case EmailIdentityCiphertextV1:
		return "brewmdm.email-identity-ciphertext/v1", true
	case EndpointSecretCiphertextV1:
		return "brewmdm.endpoint-secret-ciphertext/v1", true
	case MDMPushCredentialCiphertextV1:
		return "brewmdm.mdm-push-credential-ciphertext/v1", true
	case MDMFileVaultEscrowKeyCiphertextV1:
		return "brewmdm.mdm-filevault-escrow-key-ciphertext/v1", true
	case MDMFileVaultPRKCiphertextV1:
		return "brewmdm.mdm-filevault-prk-ciphertext/v1", true
	case MDMSealedCommandBodyCiphertextV1:
		return "brewmdm.mdm-sealed-command-body-ciphertext/v1", true
	case MDMADETokenCiphertextV1:
		return "brewmdm.mdm-ade-token-ciphertext/v1", true
	case MDMADEOnboardingKeyCiphertextV1:
		return "brewmdm.mdm-ade-onboarding-key-ciphertext/v1", true
	case MDMADEOnboardingStateCiphertextV1:
		return "brewmdm.mdm-ade-onboarding-state-ciphertext/v1", true
	case MDMADEOnboardingCandidateCiphertextV1:
		return "brewmdm.mdm-ade-onboarding-candidate-ciphertext/v1", true
	case MDMAppsBooksTokenCiphertextV1:
		return "brewmdm.mdm-apps-books-token-ciphertext/v1", true
	case MDMAppsBooksWebhookCiphertextV1:
		return "brewmdm.mdm-apps-books-webhook-ciphertext/v1", true
	case OIDCDisplayCiphertextV1:
		return "brewmdm.oidc-display-ciphertext/v1", true
	case MDMBaselineBindingCiphertextV1:
		return "brewmdm.mdm-baseline-binding-ciphertext/v1", true
	case MDMServiceCertificateChallengeCiphertextV1:
		return "brewmdm.mdm-service-certificate-challenge-ciphertext/v1", true
	case MDMDeclarationProtectedValueCiphertextV1:
		return "brewmdm.mdm-declaration-protected-value-ciphertext/v1", true
	case MDMBetaProgrammeCiphertextV1:
		return "brewmdm.mdm-beta-programme-ciphertext/v1", true
	case MDMACMEOrderIdentifierCiphertextV1:
		return "brewmdm.mdm-acme-order-identifier-ciphertext/v1", true
	case MDMAppConfigurationCiphertextV1:
		return "brewmdm.mdm-app-configuration-ciphertext/v1", true
	case MDMProfileDispatchCiphertextV1:
		return "brewmdm.mdm-profile-dispatch-ciphertext/v1", true
	case MDMServiceCAKeyCiphertextV1:
		return "brewmdm.mdm-service-ca-key-ciphertext/v1", true
	case MDMEnrolmentIssuerConnectionCiphertextV1:
		return "brewmdm.mdm-enrolment-issuer-connection-ciphertext/v1", true
	default:
		return "", false
	}
}

func validIdentity(value [16]byte) bool {
	version := value[6] >> 4
	return version >= 1 && version <= 8 && value[8]&0xc0 == 0x80
}

func validDEKGeneration(value DEKGeneration) bool {
	return value == InitialDEKGeneration
}
