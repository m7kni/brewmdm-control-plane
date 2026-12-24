package endpoint

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/updatevariant"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const (
	preauthorizedClaimSecretDomain = "brewmdm.pre-authorisation-claim-secret.v1" //nolint:gosec // Public HMAC domain separator, not credential material.
	preauthorizedChallengeDomain   = "brewmdm.pre-authorisation-challenge.v1"
	preauthorizedLocatorDomain     = "brewmdm.pre-authorisation-unused-locator.v1"
	preauthorizedProjectionDomain  = "brewmdm.pre-authorisation-proof-projection.v1"
)

var errPreauthorizedEncoding = errors.New("preauthorized canonical encoding failed")

type PreauthorizedClaimInitiationInput struct {
	EndpointUpdateVariant string
	ProposedName          string
	PublicKey             string
	PreAuthorization      string
	// SerialNumber and HardwareUUID are what the agent says about its Mac. An
	// agent sends both or neither, and neither proves the hardware. Only a token
	// sent to one Mac checks them.
	SerialNumber string
	HardwareUUID string
	// Platform and DeviceIdentityCustody are what a version 3 claim declares.
	// Both are empty for a version 2 claim, which always means macOS.
	Platform              string
	DeviceIdentityCustody string
}

// namesMac reports whether the claim carried the Mac's identity.
func (input PreauthorizedClaimInitiationInput) namesMac() bool {
	return input.SerialNumber != "" || input.HardwareUUID != ""
}

type PreauthorizedClaimInitiationResult struct {
	Message map[string]any
	Created bool
}

// InitiatePreauthorized redeems an enrolment token. It serializes admission on
// the token's row and hands it to initiateReusable. A retry with the same token
// and key reconstructs the original secret material from stored non-secret
// coordinates.
func (service *PreauthorizedEnrollmentPrepareService) InitiatePreauthorized(ctx context.Context, input PreauthorizedClaimInitiationInput) (PreauthorizedClaimInitiationResult, error) {
	if service == nil || service.pool == nil || service.lookupKeyVersion == 0 || len(service.lookupKeys[service.lookupKeyVersion]) != sha256.Size {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentUnavailable
	}
	valid, err := input.validInitiation()
	if err != nil {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentUnavailable
	}
	if !valid {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentForbidden
	}
	capability, err := base64.RawURLEncoding.Strict().DecodeString(input.PreAuthorization)
	if err != nil || len(capability) != sha256.Size || base64.RawURLEncoding.EncodeToString(capability) != input.PreAuthorization {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentForbidden
	}
	publicKey, err := base64.RawURLEncoding.Strict().DecodeString(input.PublicKey)
	if err != nil || len(publicKey) != 65 || base64.RawURLEncoding.EncodeToString(publicKey) != input.PublicKey {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentForbidden
	}
	variant, ok := updatevariant.Parse(input.EndpointUpdateVariant)
	if !ok || input.ProposedName == "" {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentForbidden
	}
	versions := []uint16{service.lookupKeyVersion}
	for version := range service.lookupKeys {
		if version != service.lookupKeyVersion {
			versions = append(versions, version)
		}
	}
	lookupMACs := make([][]byte, len(versions))
	for index, version := range versions {
		lookupMACs[index] = PreauthorizedEnrollmentLookupMAC(service.lookupKeys[version], version, capability)
	}
	fingerprint := sha256.Sum256(publicKey)
	var result PreauthorizedClaimInitiationResult
	refused := false
	var authorizationID pgtype.UUID
	if err := service.pool.QueryRow(ctx, `
		SELECT id FROM preauthorized_enrollment_authorizations
		WHERE (lookup_key_version=$1 AND lookup_mac=$2)
		   OR ($3::smallint <> 0 AND lookup_key_version=$3 AND lookup_mac=$4)`,
		int16(versions[0]), lookupMACs[0], func() int16 { //nolint:gosec // the service constructor bounds versions to MaxInt16.
			if len(versions) > 1 {
				return int16(versions[1]) //nolint:gosec // the service constructor bounds versions to MaxInt16.
			}
			return 0
		}(), func() []byte {
			if len(lookupMACs) > 1 {
				return lookupMACs[1]
			}
			return nil
		}()).Scan(&authorizationID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentForbidden
		}
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentUnavailable
	}
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionEnrollmentClaimInitiatePreauthorized)
	err = store.WithTx(txCtx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var authorization preauthorizedClaimAuthorization
		if scanErr := tx.QueryRow(ctx, `
			SELECT id,instance_id,lookup_key_version,lookup_mac,
			       endpoint_update_variant,placement,target_group_id,expires_at,state,
			       bound_device_key_fingerprint,repair_key_fingerprint,managed_delivery_id,platform,device_identity_custody
			FROM preauthorized_enrollment_authorizations WHERE id=$1 FOR UPDATE`, authorizationID).Scan(
			&authorization.id, &authorization.instanceID, &authorization.lookupKeyVersion,
			&authorization.lookupMAC,
			&authorization.variant, &authorization.placement, &authorization.targetGroupID,
			&authorization.expiresAt, &authorization.state,
			&authorization.boundFingerprint, &authorization.repairFingerprint, &authorization.managedDeliveryID, &authorization.platform, &authorization.custody,
		); scanErr != nil {
			if errors.Is(scanErr, pgx.ErrNoRows) {
				return ErrPreauthorizedEnrollmentForbidden
			}
			return fmt.Errorf("%w: lock authorization: %w", ErrPreauthorizedEnrollmentUnavailable, scanErr)
		}
		var admitErr error
		result, refused, admitErr = service.initiateReusable(ctx, tx, authorization, input, capability, publicKey, fingerprint[:], variant)
		return admitErr
	})
	if err != nil {
		return PreauthorizedClaimInitiationResult{}, err
	}
	if refused {
		return PreauthorizedClaimInitiationResult{}, ErrPreauthorizedEnrollmentForbidden
	}
	return result, nil
}

type preauthorizedClaimAuthorization struct {
	id, instanceID, targetGroupID          pgtype.UUID
	lookupKeyVersion                       int16
	lookupMAC, boundFingerprint, publicKey []byte
	repairFingerprint                      []byte
	variant, state, proposedName           string
	platform, custody                      string
	placement                              pgtype.Text
	expiresAt                              pgtype.Timestamptz
	// managedDeliveryID is set on a token automatic agent rollout sent.
	managedDeliveryID pgtype.UUID
}

type preauthorizedClaimUse struct {
	id, claimID, deviceID, keyID pgtype.UUID
	state                        string
	reservedAt                   pgtype.Timestamptz
}

func (service *PreauthorizedEnrollmentPrepareService) preauthorizedClaimCreated(ctx context.Context, tx pgx.Tx, authorization preauthorizedClaimAuthorization, use preauthorizedClaimUse) (map[string]any, error) {
	var challengeID pgtype.UUID
	var claimExpiresAt, challengeIssuedAt, challengeExpiresAt pgtype.Timestamptz
	var storedSecretDigest, storedChallengeDigest []byte
	if err := tx.QueryRow(ctx, `SELECT claim.expires_at,claim.secret_digest,challenge.id,challenge.challenge_digest,challenge.issued_at,challenge.expires_at FROM device_enrollment_claims AS claim JOIN device_authentication_challenges AS challenge ON challenge.device_id=claim.reserved_device_id AND challenge.key_id=claim.reserved_key_id AND challenge.purpose='preapproval' WHERE claim.id=$1 AND claim.reserved_device_id=$2 AND claim.reserved_key_id=$3`, use.claimID, use.deviceID, use.keyID).Scan(&claimExpiresAt, &storedSecretDigest, &challengeID, &storedChallengeDigest, &challengeIssuedAt, &challengeExpiresAt); err != nil || !challengeID.Valid || !claimExpiresAt.Valid || !challengeIssuedAt.Valid || !challengeExpiresAt.Valid {
		return nil, ErrPreauthorizedEnrollmentUnavailable
	}
	fingerprint := sha256.Sum256(authorization.publicKey)
	version := uint16(authorization.lookupKeyVersion) //nolint:gosec // schema requires a positive smallint.
	secret := service.derivePreauthorizedValue(preauthorizedClaimSecretDomain, version, authorization.id, use.id, use.claimID, use.deviceID, use.keyID, fingerprint[:])
	challenge := service.derivePreauthorizedValue(preauthorizedChallengeDomain, version, authorization.id, use.id, use.claimID, use.deviceID, use.keyID, fingerprint[:])
	secretDigest, challengeDigest := sha256.Sum256(secret), sha256.Sum256(challenge)
	if !hmac.Equal(secretDigest[:], storedSecretDigest) || !hmac.Equal(challengeDigest[:], storedChallengeDigest) {
		return nil, ErrPreauthorizedEnrollmentUnavailable
	}
	var bodyDigest []byte
	if err := tx.QueryRow(ctx, `SELECT body_digest FROM device_authentication_challenges WHERE id=$1`, challengeID).Scan(&bodyDigest); err != nil || len(bodyDigest) != sha256.Size {
		return nil, ErrPreauthorizedEnrollmentUnavailable
	}
	return map[string]any{
		"messageType": "preauthorized-claim-created", "protocolVersion": json.Number("2"), "instanceId": uuid.UUID(authorization.instanceID.Bytes).String(),
		"claimId": uuid.UUID(use.claimID.Bytes).String(), "authorizationUseId": uuid.UUID(use.id.Bytes).String(), "claimSecret": base64.RawURLEncoding.EncodeToString(secret), "expiresAt": json.Number(strconv.FormatInt(claimExpiresAt.Time.UTC().Unix(), 10)),
		"proofKind": "enrollment-key-possession", "challenge": base64.RawURLEncoding.EncodeToString(challenge), "challengeId": uuid.UUID(challengeID.Bytes).String(),
		"deviceId": uuid.UUID(use.deviceID.Bytes).String(), "keyId": uuid.UUID(use.keyID.Bytes).String(), "method": "POST", "registeredRoute": "/agent/v1/enrollment/complete",
		"issuedAt": json.Number(strconv.FormatInt(challengeIssuedAt.Time.UTC().Unix(), 10)), "challengeExpiresAt": json.Number(strconv.FormatInt(challengeExpiresAt.Time.UTC().Unix(), 10)), "bodyDigest": base64.RawURLEncoding.EncodeToString(bodyDigest),
	}, nil
}

func (service *PreauthorizedEnrollmentPrepareService) derivePreauthorizedValue(domain string, keyVersion uint16, ids ...any) []byte {
	key := service.lookupKeys[keyVersion]
	if len(key) != sha256.Size {
		return nil
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(domain))
	_, _ = mac.Write([]byte{0})
	var version [2]byte
	binary.BigEndian.PutUint16(version[:], keyVersion)
	_, _ = mac.Write(version[:])
	for _, value := range ids {
		switch typed := value.(type) {
		case pgtype.UUID:
			_, _ = mac.Write(typed.Bytes[:])
		case []byte:
			_, _ = mac.Write(typed)
		}
	}
	return mac.Sum(nil)
}

// preauthorizedProofBodyDigest is what the device's proof of a claim must cover.
func preauthorizedProofBodyDigest(input PreauthorizedClaimInitiationInput, useID, claimID, challengeID, deviceID, keyID uuid.UUID) ([sha256.Size]byte, error) {
	if input.claimCustody().version == claimInitiationV3 {
		var digest [sha256.Size]byte
		encoded, err := deviceauthv2.PreauthorisedClaimProofDigestV3(input.initiationV3(), deviceauthv2.PreauthorisedClaimCoordinatesV3{
			AuthorizationUseID: useID.String(), ClaimID: claimID.String(), ChallengeID: challengeID.String(),
			DeviceID: deviceID.String(), KeyID: keyID.String(),
		})
		if err != nil {
			return digest, err
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
		if err != nil || len(raw) != sha256.Size {
			return digest, errPreauthorizedEncoding
		}
		copy(digest[:], raw)
		return digest, nil
	}
	projection, err := preauthorizedProofProjection(input, useID, claimID, challengeID, deviceID, keyID)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(append(append([]byte(preauthorizedProjectionDomain), 0), projection...)), nil
}

// preauthorizedProofProjection is the version 2 projection.
func preauthorizedProofProjection(input PreauthorizedClaimInitiationInput, useID, claimID, challengeID, deviceID, keyID uuid.UUID) ([]byte, error) {
	type field struct{ name, value string }
	// The names stay in canonical order. An agent that sent no identity signs a
	// projection without it.
	fields := []field{
		{"authorizationUseId", useID.String()},
		{"challengeId", challengeID.String()},
		{"claimId", claimID.String()},
		{"deviceId", deviceID.String()},
		{"endpointUpdateVariant", input.EndpointUpdateVariant},
	}
	if input.namesMac() {
		fields = append(fields, field{"hardwareUuid", input.HardwareUUID})
	}
	fields = append(fields,
		field{"keyId", keyID.String()},
		field{"proposedDeviceName", input.ProposedName},
		field{"publicKey", input.PublicKey},
	)
	if input.namesMac() {
		fields = append(fields, field{"serialNumber", input.SerialNumber})
	}
	var output bytes.Buffer
	output.WriteByte('{')
	for index, field := range fields {
		if index != 0 {
			output.WriteByte(',')
		}
		output.WriteByte('"')
		output.WriteString(field.name)
		output.WriteString(`":`)
		if err := writePreauthorizedCanonicalString(&output, field.value); err != nil {
			return nil, err
		}
	}
	output.WriteByte('}')
	return output.Bytes(), nil
}

func writePreauthorizedCanonicalString(output *bytes.Buffer, value string) error {
	if !utf8.ValidString(value) {
		return errPreauthorizedEncoding
	}
	const hexDigits = "0123456789abcdef"
	output.WriteByte('"')
	for _, scalar := range value {
		switch scalar {
		case '"':
			output.WriteString(`\"`)
		case '\\':
			output.WriteString(`\\`)
		case '\b':
			output.WriteString(`\b`)
		case '\f':
			output.WriteString(`\f`)
		case '\n':
			output.WriteString(`\n`)
		case '\r':
			output.WriteString(`\r`)
		case '\t':
			output.WriteString(`\t`)
		default:
			if scalar < 0x20 {
				output.WriteString(`\u00`)
				output.WriteByte(hexDigits[(scalar>>4)&0xf])
				output.WriteByte(hexDigits[scalar&0xf])
				continue
			}
			output.WriteRune(scalar)
		}
	}
	output.WriteByte('"')
	return nil
}

// Some focused legacy enrollment harnesses install only the interactive
// claim tables. Production always has the migration, but the shared claim
// services must preserve their interactive behavior against that narrower
// schema too. The use table alone identifies mapped claims.
func preauthorizedEnrollmentPersistenceAvailable(ctx context.Context, tx pgx.Tx) (bool, error) {
	var available bool
	err := tx.QueryRow(ctx, `SELECT to_regclass('public.preauthorized_enrollment_authorization_uses') IS NOT NULL`).Scan(&available)
	return available, err
}
