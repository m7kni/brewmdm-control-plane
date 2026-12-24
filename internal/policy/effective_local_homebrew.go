package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

var errV9ProjectionChanged = errors.New("effective v9 policy projection changed")

func selectedV9VersionLockAssignment(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, reader readerProjectionV1) (*protocol.VersionLockAssignmentV1, error) {
	if !slices.Contains(reader.v9Capabilities, protocol.VisibilityCapabilityV1) {
		return nil, nil
	}
	if revision <= 0 {
		return nil, ErrPolicyUnavailable
	}
	return selectedVersionLockAssignment(ctx, tx, deviceID, uint64(revision))
}

func effectivePayloadV9(inherited protocol.EffectivePolicyPayloadV2, ceilings []protocol.VersionCeilingV1, assignment *protocol.VersionLockAssignmentV1, localWrites *protocol.LocalHomebrewWritesV1) protocol.EffectivePolicyPayloadV9 {
	payload := protocol.EffectivePolicyPayloadV9{
		SchemaRevision: protocol.EffectivePolicyPayloadSchemaRevisionV9, Formulae: inherited.Formulae, Casks: inherited.Casks,
		AdministratorContact: inherited.AdministratorContact, UpgradeSafety: inherited.UpgradeSafety,
		VersionLockAssignment: assignment, LocalHomebrewWrites: localWrites,
	}
	if len(ceilings) > 0 {
		payload.VersionCeilings = ceilings
	}
	// Unlike an omitted array, a present empty array is signed content.
	if inherited.ForbiddenLicences != nil {
		payload.ForbiddenLicences = append([]string{}, (*inherited.ForbiddenLicences)...)
	}
	if inherited.ForbiddenPackages != nil {
		payload.ForbiddenPackages = append([]protocol.EffectivePolicyBundleV2PackageReference{}, (*inherited.ForbiddenPackages)...)
	}
	if inherited.AllowedTaps != nil {
		payload.AllowedTaps = append([]string{}, (*inherited.AllowedTaps)...)
	}
	return payload
}

func buildEffectiveTransportV9(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, revision int64, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, capabilities []string, payload protocol.EffectivePolicyPayloadV9) (signedEffectiveTransport, error) {
	issuedAt := now.Unix()
	if baseline.Revision <= 0 || revision <= 0 || issuedAt < 0 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV9(payload)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	bundle := protocol.EffectivePolicyBundleV9{
		SchemaID: protocol.EffectivePolicySchemaIDV9, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV9,
		InstanceID: instanceID.String(), DeviceID: deviceID.String(),
		BaselineRevision: uint64(baseline.Revision), EffectiveRevision: uint64(revision), // #nosec G115 -- checked positive above.
		SigningKeyEpoch: root.Epoch, IssuedAt: uint64(issuedAt), // #nosec G115 -- checked non-negative above.
		Payload: payload, CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(digest[:]), CanonicalPayloadLength: uint64(len(canonical)),
	}
	signed, err := protocol.BuildEffectivePolicySignedBytesV9(bundle, capabilities)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	signature, err := signPolicyBytes(privateKey, signed)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	transport, err := protocol.EncodeEffectivePolicyTransportV9(bundle, capabilities)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV9(base64.RawURLEncoding.EncodeToString(root.PublicKey), signature, bundle, capabilities)
	if err != nil || !verified {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelope, err := authenticatedEffectivePolicyEnvelopeDigest(signed, bundle.Signatures)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(transport)
	return signedEffectiveTransport{transport: transport, canonicalPayloadDigest: digest[:], authenticatedEnvelopeDigest: envelope[:], transportDigest: transportDigest[:]}, nil
}

func validateStoredEffectiveBundleV9(stored policydb.PolicyEffectiveBundle, highest int64, instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, reader readerProjectionV1, expected protocol.EffectivePolicyPayloadV9, inventoryDependent bool) error {
	issuedAt, err := validateStoredEffectiveBundleIdentity(stored, highest, deviceID, baseline, root, reader)
	if err != nil || stored.SetupDeliveryPreissued {
		return ErrPolicyUnavailable
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV9(stored.Transport, reader.v9Capabilities)
	if err != nil || decoded.InstanceID != instanceID.String() || decoded.DeviceID != deviceID.String() ||
		!equalsStored(decoded.BaselineRevision, stored.BaselineRevision) || !equalsStored(decoded.EffectiveRevision, stored.EffectiveRevision) ||
		decoded.SigningKeyEpoch != root.Epoch || decoded.IssuedAt != issuedAt ||
		len(decoded.Signatures) != 1 || decoded.Signatures[0].Epoch != root.Epoch {
		return ErrPolicyUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV9(decoded.Payload)
	if err != nil {
		return ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	if !bytes.Equal(digest[:], stored.CanonicalPayloadDigest) {
		return ErrPolicyUnavailable
	}
	signed, err := protocol.BuildEffectivePolicySignedBytesV9(decoded, reader.v9Capabilities)
	if err != nil {
		return ErrPolicyUnavailable
	}
	envelope, err := authenticatedEffectivePolicyEnvelopeDigest(signed, decoded.Signatures)
	if err != nil || !bytes.Equal(envelope[:], stored.AuthenticatedEnvelopeDigest) {
		return ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV9(base64.RawURLEncoding.EncodeToString(root.PublicKey), decoded.Signatures[0].Signature, decoded, reader.v9Capabilities)
	if err != nil || !verified {
		return ErrPolicyUnavailable
	}
	return matchV9Projection(canonical, decoded.Payload, expected, inventoryDependent)
}

// Only the resolved fleet setting and inventory-derived safety can change
// without a new baseline/reader set. Authenticate first, then compare every
// member before deciding whether this is a cache miss or inconsistent storage.
func matchV9Projection(canonical []byte, stored, expected protocol.EffectivePolicyPayloadV9, inventoryDependent bool) error {
	want, err := protocol.CanonicalizeEffectivePolicyPayloadV9(expected)
	if err != nil {
		return ErrPolicyUnavailable
	}
	if bytes.Equal(canonical, want) {
		return nil
	}
	stored.LocalHomebrewWrites = expected.LocalHomebrewWrites
	if inventoryDependent {
		stored.UpgradeSafety = expected.UpgradeSafety
	}
	adjusted, err := protocol.CanonicalizeEffectivePolicyPayloadV9(stored)
	if err != nil || !bytes.Equal(adjusted, want) {
		return ErrPolicyUnavailable
	}
	return errV9ProjectionChanged
}
