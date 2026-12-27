package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// lockGroupReaderPair admits a group projection session only while its Mac is
// still the verified pair it authenticated as. The channel lock it takes is
// held to commit, so a rotation cannot pass between this check and delivery.
func lockGroupReaderPair(ctx context.Context, tx pgx.Tx, session lockedPolicyDeviceSession) (setupbinding.Binding, error) {
	binding, eligibility, err := setupbinding.SessionPair(ctx, tx, session.DeviceID, session.ID)
	switch {
	case err != nil:
		return setupbinding.Binding{}, store.QueryFailure(err, ErrPolicyUnavailable)
	case eligibility == setupbinding.Busy:
		return setupbinding.Binding{}, ErrReaderPairBusy
	case eligibility != setupbinding.Eligible:
		return setupbinding.Binding{}, ErrPolicyUnauthorized
	}
	return binding, nil
}

// resolveGroupProjection evaluates the endpoint's group locks for a reader that
// can carry nothing but them. This reader has no ceilings or tap trust,
// so a selection with any of those is refused, never served without the term.
func resolveGroupProjection(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, deviceID uuid.UUID, baselineRevision int64) (versionlock.GroupProjection, error) {
	ceilings, err := versionceiling.Load(ctx, tx, baselineRevision)
	if err != nil || len(ceilings) != 0 {
		return versionlock.GroupProjection{}, ErrPolicyUnavailable
	}
	taps, err := policyTapTrustTerms(ctx, queries, baselineRevision)
	if err != nil || len(taps) != 0 {
		return versionlock.GroupProjection{}, ErrPolicyUnavailable
	}
	group, err := versionlock.ResolveGroupProjection(ctx, tx, deviceID)
	if err != nil {
		return versionlock.GroupProjection{}, ErrPolicyUnavailable
	}
	return group, nil
}

// effectivePayloadV10 binds the evaluated selection to one revision and one
// issue instant. A conflict or an absence carries no assignment.
func effectivePayloadV10(inherited protocol.EffectivePolicyPayloadV2, localWrites *protocol.LocalHomebrewWritesV1, group versionlock.GroupProjection, revision int64, issuedAt time.Time) (protocol.EffectivePolicyPayloadV10, error) {
	if revision <= 0 {
		return protocol.EffectivePolicyPayloadV10{}, ErrPolicyUnavailable
	}
	terms := effectivePayloadV9(inherited, nil, nil, localWrites)
	payload := protocol.EffectivePolicyPayloadV10{
		SchemaRevision: protocol.EffectivePolicyPayloadSchemaRevisionV10,
		Formulae:       terms.Formulae, Casks: terms.Casks, ForbiddenLicences: terms.ForbiddenLicences,
		ForbiddenPackages: terms.ForbiddenPackages, AllowedTaps: terms.AllowedTaps,
		AdministratorContact: terms.AdministratorContact, UpgradeSafety: terms.UpgradeSafety,
		LocalHomebrewWrites: terms.LocalHomebrewWrites,
	}
	var err error
	if payload.VersionLockProjection, payload.VersionLockAssignment, err = projectedLock(group, revision, issuedAt); err != nil {
		return protocol.EffectivePolicyPayloadV10{}, err
	}
	return payload, nil
}

func projectedLock(group versionlock.GroupProjection, revision int64, issuedAt time.Time) (protocol.VersionLockProjectionV10, *protocol.VersionLockAssignmentV1, error) {
	if revision <= 0 {
		return "", nil, ErrPolicyUnavailable
	}
	switch group.State {
	case versionlock.GroupNone:
		return protocol.VersionLockProjectionNoneV10, nil, nil
	case versionlock.GroupConflict:
		return protocol.VersionLockProjectionConflictV10, nil, nil
	case versionlock.GroupAssigned:
		return protocol.VersionLockProjectionAssignedV10, &protocol.VersionLockAssignmentV1{
			SchemaID: versionLockAssignmentSchemaID, SchemaVersion: 1,
			Semantic: "advisory-desired-state", RequiredConsumerCapability: protocol.VisibilityCapabilityV1,
			EffectiveRevision: uint64(revision), ManifestDigest: group.ManifestDigest, // #nosec G115 -- positive above.
			SnapshotID: group.SnapshotID, IssuedAt: issuedAt.UTC().Format(time.RFC3339Nano),
		}, nil
	default:
		return "", nil, ErrPolicyUnavailable
	}
}

func buildEffectiveTransportV10(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, revision int64, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, capabilities []string, payload protocol.EffectivePolicyPayloadV10) (signedEffectiveTransport, error) {
	issuedAt := now.Unix()
	if baseline.Revision <= 0 || revision <= 0 || issuedAt < 0 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV10(payload)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	bundle := protocol.EffectivePolicyBundleV10{
		SchemaID: protocol.EffectivePolicySchemaIDV10, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV10,
		InstanceID: instanceID.String(), DeviceID: deviceID.String(),
		BaselineRevision: uint64(baseline.Revision), EffectiveRevision: uint64(revision), // #nosec G115 -- checked positive above.
		SigningKeyEpoch: root.Epoch, IssuedAt: uint64(issuedAt), // #nosec G115 -- checked non-negative above.
		Payload: payload, CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(digest[:]), CanonicalPayloadLength: uint64(len(canonical)),
	}
	signed, err := protocol.BuildEffectivePolicySignedBytesV10(bundle, capabilities)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	signature, err := signPolicyBytes(privateKey, signed)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	transport, err := protocol.EncodeEffectivePolicyTransportV10(bundle, capabilities)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	_, verified, err := protocol.AuthenticateEffectivePolicyV10(transport, capabilities, attributeTrust(instanceID, deviceID, root))
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelope, err := base64.RawURLEncoding.DecodeString(verified.Identity().AuthenticatedEnvelopeDigest)
	if err != nil || len(envelope) != sha256.Size {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(transport)
	return signedEffectiveTransport{transport: transport, canonicalPayloadDigest: digest[:], authenticatedEnvelopeDigest: envelope, transportDigest: transportDigest[:]}, nil
}

// validateStoredGroupProjection returns nil only for a head that still says
// exactly what is selected now, and errV9ProjectionChanged when a new revision
// is due. Anything it cannot verify is unavailable, never a cache miss.
func validateStoredGroupProjection(ctx context.Context, tx pgx.Tx, stored policydb.PolicyEffectiveBundle, highest int64, instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, reader readerProjectionV1, inherited protocol.EffectivePolicyPayloadV2, localWrites *protocol.LocalHomebrewWritesV1, group versionlock.GroupProjection, inventoryDependent bool) error {
	issued, err := validateStoredEffectiveBundleIdentity(stored, highest, deviceID, baseline, root, reader)
	if err != nil || stored.SetupDeliveryPreissued {
		return ErrPolicyUnavailable
	}
	bundle, verified, err := protocol.AuthenticateEffectivePolicyV10(stored.Transport, reader.groupCapabilities, attributeTrust(instanceID, deviceID, root))
	encode := base64.RawURLEncoding.EncodeToString
	if err != nil || bundle.IssuedAt != issued || !equalsStored(bundle.EffectiveRevision, highest) || !equalsStored(bundle.BaselineRevision, baseline.Revision) ||
		bundle.CanonicalPayloadSHA256 != encode(stored.CanonicalPayloadDigest) || verified.Identity().AuthenticatedEnvelopeDigest != encode(stored.AuthenticatedEnvelopeDigest) {
		return ErrPolicyUnavailable
	}
	if err := matchGroupAssignmentRow(ctx, tx, deviceID, highest, stored.Transport, bundle.Payload.VersionLockAssignment); err != nil {
		return err
	}
	expected, err := effectivePayloadV10(inherited, localWrites, group, highest, stored.IssuedAt.Time)
	if err != nil {
		return err
	}
	want, err := protocol.CanonicalizeEffectivePolicyPayloadV10(expected)
	if err != nil {
		return ErrPolicyUnavailable
	}
	if digest := sha256.Sum256(want); bytes.Equal(digest[:], stored.CanonicalPayloadDigest) {
		return nil
	}
	// Only the group selection, the fleet setting or derived safety may change
	// within one baseline.
	adjusted := bundle.Payload
	adjusted.VersionLockProjection, adjusted.VersionLockAssignment = expected.VersionLockProjection, expected.VersionLockAssignment
	adjusted.LocalHomebrewWrites = expected.LocalHomebrewWrites
	if inventoryDependent {
		adjusted.UpgradeSafety = expected.UpgradeSafety
	}
	raw, err := protocol.CanonicalizeEffectivePolicyPayloadV10(adjusted)
	if err != nil || !bytes.Equal(raw, want) {
		return ErrPolicyUnavailable
	}
	return errV9ProjectionChanged
}

// matchGroupAssignmentRow checks that the receipt target recorded for a head is
// the one its signed bytes name, and that a head without one records none.
func matchGroupAssignmentRow(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, transport []byte, signed *protocol.VersionLockAssignmentV1) error {
	var digest, recorded []byte
	var snapshot string
	err := tx.QueryRow(ctx, `SELECT manifest_digest,snapshot_id,signed_assignment FROM version_lock_assignments WHERE endpoint_id=$1 AND effective_revision=$2`, deviceID, revision).Scan(&digest, &snapshot, &recorded)
	if errors.Is(err, pgx.ErrNoRows) && signed == nil {
		return nil
	}
	if err != nil || signed == nil || hex.EncodeToString(digest) != signed.ManifestDigest || snapshot != signed.SnapshotID || !bytes.Equal(recorded, transport) {
		return ErrPolicyUnavailable
	}
	return nil
}

// insertGroupAssignment records the receipt target of a projected assignment.
// Its signed form is the whole signed policy, which also tells it apart from an
// explicitly seeded assignment. A row already at this revision is an error.
func insertGroupAssignment(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, transport []byte, group versionlock.GroupProjection, issuedAt time.Time) error {
	if group.State != versionlock.GroupAssigned {
		return nil
	}
	digest, err := hex.DecodeString(group.ManifestDigest)
	if err != nil {
		return ErrPolicyUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO version_lock_assignments(endpoint_id,effective_revision,manifest_digest,snapshot_id,signed_assignment,assigned_at)
		VALUES($1,$2,$3,$4,$5,$6)`, deviceID, revision, digest, group.SnapshotID, transport, pgconv.Timestamptz(issuedAt.UTC())); err != nil {
		return ErrPolicyUnavailable
	}
	return nil
}

// recordGroupDelivery binds a fresh projection to its session and Mac pair, in
// the fetch transaction. A replay must find that evidence unchanged. The tier
// is projection for v10 and combined for v12.
func recordGroupDelivery(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, session lockedPolicyDeviceSession, issued issuedEffectiveBundle, tier string, binding setupbinding.Binding) error {
	if issued.fresh {
		if _, err := tx.Exec(ctx, `INSERT INTO policy_reader_issuances(device_id,effective_revision,session_id,instance_id,tier,enrolment_id,authentication_generation,projection)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, session.DeviceID, issued.revision, session.ID, instanceID, tier, binding.Enrolment, binding.Generation, string(issued.group)); err != nil {
			return ErrPolicyUnavailable
		}
		return nil
	}
	var recorded bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_reader_issuances
		WHERE device_id=$1 AND effective_revision=$2 AND instance_id=$3 AND tier=$7
		AND enrolment_id=$4 AND authentication_generation=$5 AND projection=$6)`, session.DeviceID, issued.revision, instanceID, binding.Enrolment, binding.Generation, string(issued.group), tier).Scan(&recorded); err != nil || !recorded {
		return ErrPolicyUnavailable
	}
	return nil
}
