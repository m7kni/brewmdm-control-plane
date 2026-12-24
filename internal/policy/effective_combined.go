package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// combinedReaders is the one reader set a v12 envelope is issued to.
var combinedReaders = []string{
	deviceauthv2.LocalHomebrewWritesReaderCapabilityV1,
	deviceauthv2.ManagedScriptsReaderCapabilityV3,
	deviceauthv2.ManagedTapTrustReaderCapabilityV3,
	deviceauthv2.UpgradeSafetyReaderCapabilityV1,
	deviceauthv2.VersionCeilingsEnforcementCapabilityV1,
	deviceauthv2.VersionLockProjectionReaderCapabilityV1,
	protocol.VisibilityCapabilityV1,
}

// combinedTerms are the evaluated parts of a v12 policy before it is bound to
// a revision and an issue instant.
type combinedTerms struct {
	inherited protocol.EffectivePolicyPayloadV9
	group     versionlock.GroupProjection
	taps      []protocol.TapTrustEntryV1
}

// loadCombinedTerms evaluates what only this reader carries together.
func loadCombinedTerms(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, deviceID uuid.UUID, baselineRevision int64, payload protocol.EffectivePolicyPayloadV2, inherited protocol.EffectivePolicyPayloadV9) (combinedTerms, error) {
	terms := combinedTerms{inherited: inherited}
	var err error
	if terms.group, err = versionlock.ResolveGroupProjection(ctx, tx, deviceID); err != nil {
		return combinedTerms{}, ErrPolicyUnavailable
	}
	trust, err := resolveTapTrust(ctx, tx, queries, baselineRevision, payload)
	if err != nil {
		return combinedTerms{}, err
	}
	terms.taps = trust.entries
	return terms, nil
}

func (terms combinedTerms) payload(revision int64, issuedAt time.Time) (protocol.EffectivePolicyPayloadV12, error) {
	if issuedAt.Unix() < 0 || terms.taps == nil {
		return protocol.EffectivePolicyPayloadV12{}, ErrPolicyUnavailable
	}
	projection, assignment, err := projectedLock(terms.group, revision, issuedAt)
	if err != nil {
		return protocol.EffectivePolicyPayloadV12{}, err
	}
	inherited := terms.inherited
	return protocol.EffectivePolicyPayloadV12{
		SchemaRevision: protocol.EffectivePolicyPayloadSchemaRevisionV12,
		Formulae:       inherited.Formulae, Casks: inherited.Casks, ForbiddenLicences: inherited.ForbiddenLicences,
		ForbiddenPackages: inherited.ForbiddenPackages, AllowedTaps: inherited.AllowedTaps,
		AdministratorContact: inherited.AdministratorContact, UpgradeSafety: inherited.UpgradeSafety,
		VersionLockAssignment: assignment, VersionCeilings: inherited.VersionCeilings,
		LocalHomebrewWrites: inherited.LocalHomebrewWrites,
		TapTrust:            terms.taps, VersionLockProjection: projection,
	}, nil
}

type combinedFrame struct {
	bundle           protocol.EffectivePolicyBundleV12
	canonical, frame []byte
	digest           [sha256.Size]byte
}

// frameCombined builds the same frame for a fresh head and for a check of a
// stored one.
func frameCombined(bundle protocol.EffectivePolicyBundleV12, caps []string) (combinedFrame, error) {
	bundle.Signatures = nil
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV12(bundle.Payload)
	if err != nil {
		return combinedFrame{}, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	bundle.CanonicalPayloadSHA256 = base64.RawURLEncoding.EncodeToString(digest[:])
	bundle.CanonicalPayloadLength = uint64(len(canonical))
	raw, err := protocol.BuildEffectivePolicySignedBytesV12(bundle, caps)
	if err != nil {
		return combinedFrame{}, ErrPolicyUnavailable
	}
	return combinedFrame{bundle: bundle, canonical: canonical, frame: raw, digest: digest}, nil
}

func buildCombinedTransport(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, next int64, root sealedSigningRoot, key *ecdsa.PrivateKey, now time.Time, caps []string, terms combinedTerms) (signedEffectiveTransport, error) {
	if now.Unix() < 0 || baseline.Revision <= 0 || next <= 0 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	issued := uint64(now.Unix()) // #nosec G115 -- nonnegative above.
	payload, err := terms.payload(next, now)
	if err != nil {
		return signedEffectiveTransport{}, err
	}
	selected, err := frameCombined(protocol.EffectivePolicyBundleV12{
		SchemaID: protocol.EffectivePolicySchemaIDV12, ProtocolVersion: protocol.EffectivePolicyProtocolVersionV12,
		InstanceID: instanceID.String(), DeviceID: deviceID.String(), SigningKeyEpoch: root.Epoch, IssuedAt: issued,
		BaselineRevision: uint64(baseline.Revision), EffectiveRevision: uint64(next), // #nosec G115 -- positive above.
		Payload: payload,
	}, caps)
	if err != nil {
		return signedEffectiveTransport{}, err
	}
	bundle := selected.bundle
	signature, err := signPolicyBytes(key, selected.frame)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	raw, err := protocol.EncodeEffectivePolicyTransportV12(bundle, caps)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	decoded, standing, err := protocol.AuthenticateEffectivePolicyV12(raw, caps, attributeTrust(instanceID, deviceID, root), issued)
	if err != nil || decoded.CanonicalPayloadSHA256 != bundle.CanonicalPayloadSHA256 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelope, err := base64.RawURLEncoding.DecodeString(standing.Identity().AuthenticatedEnvelopeDigest)
	if err != nil || len(envelope) != sha256.Size {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(raw)
	return signedEffectiveTransport{transport: raw, canonicalPayloadDigest: selected.digest[:], authenticatedEnvelopeDigest: envelope, transportDigest: transportDigest[:]}, nil
}

// validateStoredCombined accepts a head that still says exactly what is selected
// now, and returns errV9ProjectionChanged when a new revision is due.
// Anything it cannot verify is unavailable, never a cache miss.
func validateStoredCombined(ctx context.Context, tx pgx.Tx, stored policydb.PolicyEffectiveBundle, highest int64, instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, reader readerProjectionV1, terms combinedTerms, inventoryDependent bool, now time.Time) error {
	issued, err := validateStoredEffectiveBundleIdentity(stored, highest, deviceID, baseline, root, reader)
	if err != nil || stored.SetupDeliveryPreissued || now.Unix() < 0 || now.Before(stored.IssuedAt.Time) {
		return ErrPolicyUnavailable
	}
	// Authenticate the head as it was issued. One that still carries scripts is
	// replaced below, whether or not they have expired.
	bundle, standing, err := protocol.AuthenticateEffectivePolicyV12(stored.Transport, reader.combinedCapabilities, attributeTrust(instanceID, deviceID, root), issued)
	encode := base64.RawURLEncoding.EncodeToString
	if err != nil || bundle.IssuedAt != issued || !equalsStored(bundle.EffectiveRevision, highest) || !equalsStored(bundle.BaselineRevision, baseline.Revision) ||
		bundle.CanonicalPayloadSHA256 != encode(stored.CanonicalPayloadDigest) || standing.Identity().AuthenticatedEnvelopeDigest != encode(stored.AuthenticatedEnvelopeDigest) {
		return ErrPolicyUnavailable
	}
	if err := matchGroupAssignmentRow(ctx, tx, deviceID, highest, stored.Transport, bundle.Payload.VersionLockAssignment); err != nil {
		return err
	}
	expected := bundle
	if expected.Payload, err = terms.payload(highest, stored.IssuedAt.Time); err != nil {
		return err
	}
	selected, err := frameCombined(expected, reader.combinedCapabilities)
	if err != nil {
		return err
	}
	if bytes.Equal(selected.digest[:], stored.CanonicalPayloadDigest) {
		return nil
	}
	// Only scripts that leave, tap trust, the group selection, the fleet setting
	// or derived safety may change within one baseline.
	want, adjusted := selected.bundle.Payload, bundle.Payload
	adjusted.ManagedScripts, adjusted.TapTrust = nil, want.TapTrust
	adjusted.VersionLockProjection, adjusted.VersionLockAssignment = want.VersionLockProjection, want.VersionLockAssignment
	adjusted.LocalHomebrewWrites = want.LocalHomebrewWrites
	if inventoryDependent {
		adjusted.UpgradeSafety = want.UpgradeSafety
	}
	raw, err := protocol.CanonicalizeEffectivePolicyPayloadV12(adjusted)
	if err != nil || !bytes.Equal(raw, selected.canonical) {
		return ErrPolicyUnavailable
	}
	return errV9ProjectionChanged
}

// standingCombinedPolicy is one issued v12 policy, authenticated again from the
// stored bytes without a clock. It can bind evidence and never yields a script.
type standingCombinedPolicy struct {
	policy protocol.AuthenticatedStandingPolicyV12
	taps   []protocol.TapTrustEntryV1
}

// loadStandingCombined returns pgx.ErrNoRows when the revision was not issued as
// a combined policy. The key it was signed with may since have been retired.
func loadStandingCombined(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64) (standingCombinedPolicy, error) {
	var instanceID uuid.UUID
	var transport, transportDigest, envelope, readers, public []byte
	var epoch int64
	err := tx.QueryRow(ctx, `SELECT i.instance_id,b.transport,b.transport_digest,b.authenticated_envelope_digest,b.reader_capability_set_digest,k.epoch,k.public_key
		FROM policy_reader_issuances i
		JOIN policy_effective_bundles b USING(device_id,effective_revision)
		JOIN policy_signing_roots k ON k.epoch=b.signing_epoch AND k.instance_id=i.instance_id
		WHERE i.device_id=$1 AND i.effective_revision=$2 AND i.tier='combined'`, deviceID, revision).Scan(
		&instanceID, &transport, &transportDigest, &envelope, &readers, &epoch, &public)
	if errors.Is(err, pgx.ErrNoRows) {
		return standingCombinedPolicy{}, pgx.ErrNoRows
	}
	sum := sha256.Sum256(transport)
	set, setErr := deviceauthv2.ReaderCapabilitySetDigestV10(combinedReaders)
	if err != nil || setErr != nil || epoch <= 0 || set != hex.EncodeToString(readers) || !bytes.Equal(sum[:], transportDigest) {
		return standingCombinedPolicy{}, ErrPolicyUnavailable
	}
	trust := attributeTrust(instanceID, deviceID, sealedSigningRoot{Epoch: uint64(epoch), PublicKey: public}) // #nosec G115 -- positive above.
	standing, err := protocol.AuthenticateStandingPolicyV12(transport, combinedReaders, trust)
	if err != nil || !equalsStored(standing.Identity().EffectiveRevision, revision) || standing.Identity().AuthenticatedEnvelopeDigest != base64.RawURLEncoding.EncodeToString(envelope) {
		return standingCombinedPolicy{}, ErrPolicyUnavailable
	}
	bundle, err := protocol.DecodeEffectivePolicyTransportV12(transport, combinedReaders)
	if err != nil {
		return standingCombinedPolicy{}, ErrPolicyUnavailable
	}
	return standingCombinedPolicy{policy: standing, taps: slices.Clone(bundle.Payload.TapTrust)}, nil
}
