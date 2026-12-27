package policy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type signedEffectiveTransport struct {
	transport                   []byte
	canonicalPayloadDigest      []byte
	authenticatedEnvelopeDigest []byte
	transportDigest             []byte
}

type issuedEffectiveBundle struct {
	revision  int64
	transport []byte
	fresh     bool
	preissued bool
	group     versionlock.GroupProjectionState
}

func (service *Service) issueEffectiveBundle(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, reader readerProjectionV1) (issuedEffectiveBundle, error) {
	if tx == nil || queries == nil || instanceID == uuid.Nil || deviceID == uuid.Nil || baseline.Revision <= 0 || baseline.SigningEpoch <= 0 || uint64(baseline.SigningEpoch) != root.Epoch || privateKey == nil {
		return issuedEffectiveBundle{}, ErrPolicyUnavailable
	}
	payload, canonical, err := projectEffectivePayloadV2(baseline, reader)
	if err != nil {
		return issuedEffectiveBundle{}, err
	}
	projection := effectivePayloadProjection{canonical: canonical}
	if reader.upgradeSafety {
		payload.UpgradeSafety, projection.inventoryDependent, err = projectUpgradeSafety(ctx, tx, deviceID, now, baseline.Revision, payload)
		if err != nil {
			return issuedEffectiveBundle{}, err
		}
		if projection.inventoryDependent {
			projection.withoutSafety = canonical // sidecar and baseline wire safety are mutually exclusive
			canonical, err = protocol.CanonicalizeEffectivePolicyPayloadV2(payload)
			if err != nil {
				return issuedEffectiveBundle{}, ErrPolicyUnavailable
			}
			projection.canonical = canonical
		}
	}
	ceilings, err := readerVersionCeilings(ctx, tx, baseline.Revision, reader)
	if err != nil {
		return issuedEffectiveBundle{}, err
	}
	linux, err := isLinuxDevice(ctx, tx, deviceID)
	if err != nil {
		return issuedEffectiveBundle{}, err
	}
	if linux {
		payload, ceilings = linuxPayload(payload), linuxCeilings(ceilings)
		if projection.canonical, err = protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
			return issuedEffectiveBundle{}, ErrPolicyUnavailable
		}
		canonical = projection.canonical
		if projection.inventoryDependent {
			without := payload
			without.UpgradeSafety = nil
			if projection.withoutSafety, err = protocol.CanonicalizeEffectivePolicyPayloadV2(without); err != nil {
				return issuedEffectiveBundle{}, ErrPolicyUnavailable
			}
		}
	}
	settings := runtimesettings.NewStore(service.pool, runtimesettings.Shipped).InTx(tx)
	var localWrites *protocol.LocalHomebrewWritesV1
	if reader.v9Capabilities != nil || reader.groupCapabilities != nil || reader.combinedCapabilities != nil {
		allow, err := runtimesettings.ReadAllowLocalHomebrewWrites(ctx, settings)
		if err != nil {
			return issuedEffectiveBundle{}, ErrPolicyUnavailable
		}
		if !allow {
			deny := protocol.LocalHomebrewWritesDenyV1
			localWrites = &deny
		}
	}
	if reader.attributeScripts {
		ready, err := lockScriptIssuanceReadiness(ctx, tx, instanceID, deviceID)
		if err != nil || !ready {
			return issuedEffectiveBundle{}, ErrPolicyUnavailable
		}
	}
	if err := queries.EnsurePolicyDeviceHead(ctx, pgconv.UUID(deviceID)); err != nil {
		return issuedEffectiveBundle{}, ErrPolicyUnavailable
	}
	highest, err := queries.LockPolicyDeviceHead(ctx, pgconv.UUID(deviceID))
	if err != nil || highest < 0 {
		return issuedEffectiveBundle{}, ErrPolicyUnavailable
	}
	var group versionlock.GroupProjection
	if reader.groupCapabilities != nil {
		if group, err = resolveGroupProjection(ctx, tx, queries, deviceID, baseline.Revision); err != nil {
			return issuedEffectiveBundle{}, err
		}
	}
	var combined combinedTerms
	if reader.combinedCapabilities != nil {
		if combined, err = loadCombinedTerms(ctx, tx, queries, deviceID, baseline.Revision, payload, effectivePayloadV9(payload, ceilings, nil, localWrites)); err != nil {
			return issuedEffectiveBundle{}, err
		}
		group = combined.group
	}
	stored, err := queries.GetCurrentEffectivePolicyBundle(ctx, policydb.GetCurrentEffectivePolicyBundleParams{
		DeviceID: pgconv.UUID(deviceID), EffectiveRevision: highest, BaselineRevision: baseline.Revision,
		SigningEpoch: baseline.SigningEpoch, ReaderCapabilitySetDigest: reader.digest[:],
	})
	if err == nil && signedUnderLongNames(stored) {
		// Signed before names were shortened. The projection cannot match it, and
		// refusing it would leave the Mac without a policy, so sign once more.
		err = pgx.ErrNoRows
	}
	if err == nil && reader.v9Capabilities != nil {
		assignment, assignmentErr := selectedV9VersionLockAssignment(ctx, tx, deviceID, highest, reader)
		if assignmentErr != nil {
			return issuedEffectiveBundle{}, assignmentErr
		}
		expected := effectivePayloadV9(payload, ceilings, assignment, localWrites)
		if reader.attributeScripts {
			err = validateStoredAttributes(stored, highest, instanceID, deviceID, baseline, root, reader, expected, projection.inventoryDependent, now)
		} else {
			err = validateStoredEffectiveBundleV9(stored, highest, instanceID, deviceID, baseline, root, reader, expected, projection.inventoryDependent)
		}
		if err == nil {
			return issuedEffectiveBundle{revision: stored.EffectiveRevision, transport: append([]byte(nil), stored.Transport...)}, nil
		}
	}
	if err == nil && reader.groupCapabilities != nil {
		err = validateStoredGroupProjection(ctx, tx, stored, highest, instanceID, deviceID, baseline, root, reader, payload, localWrites, group, projection.inventoryDependent)
		if err == nil {
			return issuedEffectiveBundle{revision: stored.EffectiveRevision, transport: append([]byte(nil), stored.Transport...), group: group.State}, nil
		}
	}
	if err == nil && reader.combinedCapabilities != nil {
		err = validateStoredCombined(ctx, tx, stored, highest, instanceID, deviceID, baseline, root, reader, combined, projection.inventoryDependent, now)
		if err == nil {
			return issuedEffectiveBundle{revision: stored.EffectiveRevision, transport: append([]byte(nil), stored.Transport...), group: group.State}, nil
		}
	}
	if err == nil && reader.managedScripts {
		carries, scriptsErr := storedScripts(ctx, tx, deviceID, highest)
		if scriptsErr != nil {
			return issuedEffectiveBundle{}, scriptsErr
		}
		if carries {
			err = pgx.ErrNoRows
		}
	}
	if err == nil {
		transport, validationErr := validateStoredEffectiveBundle(stored, highest, instanceID, deviceID, baseline, root, reader, projection, ceilings)
		if validationErr == nil {
			return issuedEffectiveBundle{revision: stored.EffectiveRevision, transport: transport, preissued: stored.SetupDeliveryPreissued}, nil
		}
		err = validationErr
	}
	if (!errors.Is(err, pgx.ErrNoRows) && !errors.Is(err, errUpgradeSafetyProjectionChanged) && !errors.Is(err, errV9ProjectionChanged)) || highest == math.MaxInt64 {
		return issuedEffectiveBundle{}, ErrPolicyUnavailable
	}

	// Only the current head is reusable. A resolved setting or safety change
	// consumes a revision, like a new reader set or a legacy NULL.
	next := highest + 1
	var assignment *protocol.VersionLockAssignmentV1
	switch {
	case reader.groupCapabilities != nil || reader.combinedCapabilities != nil:
		// The group projection carries its own assignment, never a seeded one.
		// The cache miss or changed selection that reached here is handled.
		err = nil
	case reader.v9Capabilities != nil:
		assignment, err = selectedV9VersionLockAssignment(ctx, tx, deviceID, next, reader)
	default:
		assignment, err = selectedVersionLockAssignment(ctx, tx, deviceID, uint64(next))
	}
	if err != nil {
		return issuedEffectiveBundle{}, err
	}
	var signed signedEffectiveTransport
	switch {
	case reader.combinedCapabilities != nil:
		signed, err = buildCombinedTransport(instanceID, deviceID, baseline, next, root, privateKey, now, reader.combinedCapabilities, combined)
	case reader.groupCapabilities != nil:
		var projected protocol.EffectivePolicyPayloadV10
		if projected, err = effectivePayloadV10(payload, localWrites, group, next, now); err == nil {
			signed, err = buildEffectiveTransportV10(instanceID, deviceID, baseline, next, root, privateKey, now, reader.groupCapabilities, projected)
		}
	case reader.attributeScripts:
		projected := effectivePayloadV9(payload, ceilings, assignment, localWrites)
		signed, err = buildAttributeTransport(instanceID, deviceID, baseline, next, root, privateKey, now, reader.v9Capabilities, projected)
	case reader.v9Capabilities != nil:
		projected := effectivePayloadV9(payload, ceilings, assignment, localWrites)
		signed, err = buildEffectiveTransportV9(instanceID, deviceID, baseline, next, root, privateKey, now, reader.v9Capabilities, projected)
	default:
		signed, err = buildEffectiveTransport(instanceID, deviceID, baseline, uint64(next), root, privateKey, now, payload, canonical, assignment, ceilings)
	}
	if err != nil {
		return issuedEffectiveBundle{}, err
	}
	if err := queries.InsertEffectivePolicyBundle(ctx, policydb.InsertEffectivePolicyBundleParams{
		DeviceID: pgconv.UUID(deviceID), EffectiveRevision: next, BaselineRevision: baseline.Revision,
		SigningEpoch: baseline.SigningEpoch, IssuedAt: pgconv.Timestamptz(now.UTC()), ReaderCapabilitySetDigest: reader.digest[:],
		CanonicalPayloadDigest: signed.canonicalPayloadDigest, AuthenticatedEnvelopeDigest: signed.authenticatedEnvelopeDigest,
		Transport: signed.transport, TransportDigest: signed.transportDigest,
		SetupDeliveryPreissued: false,
	}); err != nil {
		return issuedEffectiveBundle{}, ErrPolicyUnavailable
	}
	rows, err := queries.AdvancePolicyDeviceHead(ctx, policydb.AdvancePolicyDeviceHeadParams{
		EffectiveRevision: next, DeviceID: pgconv.UUID(deviceID), ExpectedEffectiveRevision: highest,
	})
	if err != nil || rows != 1 {
		return issuedEffectiveBundle{}, ErrPolicyUnavailable
	}
	if reader.groupCapabilities != nil || reader.combinedCapabilities != nil {
		if err := insertGroupAssignment(ctx, tx, deviceID, next, signed.transport, group, now); err != nil {
			return issuedEffectiveBundle{}, err
		}
	}
	return issuedEffectiveBundle{revision: next, transport: signed.transport, fresh: true, group: group.State}, nil
}

// signedUnderLongNames reports whether an intact stored bundle has a tap or
// package name that is no longer signed. Any other bundle, a damaged one
// included, is left for its validator to accept or refuse.
func signedUnderLongNames(stored policydb.PolicyEffectiveBundle) bool {
	digest := sha256.Sum256(stored.Transport)
	var bundle struct {
		Payload struct {
			protocol.EffectivePolicyPayloadV2
			VersionCeilings []protocol.VersionCeilingV1 `json:"versionCeilings"`
		} `json:"payload"`
	}
	if !bytes.Equal(digest[:], stored.TransportDigest) || json.Unmarshal(stored.Transport, &bundle) != nil {
		return false
	}
	_, renamed := policyname.Shorten(bundle.Payload.EffectivePolicyPayloadV2)
	return renamed || slices.ContainsFunc(bundle.Payload.VersionCeilings, func(ceiling protocol.VersionCeilingV1) bool {
		return policyname.Package(ceiling.Package.Identity) != ceiling.Package.Identity
	})
}

func selectedVersionLockAssignment(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, effectiveRevision uint64) (*protocol.VersionLockAssignmentV1, error) {
	if effectiveRevision == 0 || effectiveRevision > math.MaxInt64 {
		return nil, ErrPolicyUnavailable
	}
	storedEffectiveRevision := int64(effectiveRevision) // #nosec G115 -- bounded immediately above.
	var manifestDigest []byte
	var snapshotID, manifestSnapshotID string
	var canonicalManifest []byte
	var assignedAt time.Time
	err := tx.QueryRow(ctx, `SELECT assignment.manifest_digest,assignment.snapshot_id,assignment.assigned_at,manifest.snapshot_id,manifest.canonical_document
		FROM version_lock_assignments AS assignment
		JOIN version_lock_manifests AS manifest ON manifest.manifest_digest=assignment.manifest_digest
		WHERE assignment.endpoint_id=$1 AND assignment.effective_revision=$2`, deviceID, storedEffectiveRevision).Scan(&manifestDigest, &snapshotID, &assignedAt, &manifestSnapshotID, &canonicalManifest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || len(manifestDigest) != sha256.Size || snapshotID == "" || snapshotID != manifestSnapshotID || assignedAt.IsZero() {
		return nil, ErrPolicyUnavailable
	}
	if !validVersionLockManifest(manifestDigest, snapshotID, canonicalManifest) {
		return nil, ErrPolicyUnavailable
	}
	value := versionLockAssignment(effectiveRevision, manifestDigest, snapshotID, assignedAt)
	return &value, nil
}

// selectedVersionLockAssignments is selectedVersionLockAssignment for a set of
// devices, each at the revision with the same index. It reads and checks each
// manifest once, however many devices share it. A device without an assignment
// has no entry.
func selectedVersionLockAssignments(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID, effectiveRevisions []int64) (map[uuid.UUID]*protocol.VersionLockAssignmentV1, error) {
	type assigned struct {
		device     uuid.UUID
		revision   int64
		digest     [sha256.Size]byte
		snapshotID string
		at         time.Time
	}
	rows, err := tx.Query(ctx, `SELECT assignment.endpoint_id,assignment.effective_revision,assignment.manifest_digest,assignment.snapshot_id,assignment.assigned_at
		FROM unnest($1::uuid[],$2::bigint[]) AS wanted(device_id,revision)
		JOIN version_lock_assignments AS assignment ON assignment.endpoint_id=wanted.device_id AND assignment.effective_revision=wanted.revision`, deviceIDs, effectiveRevisions)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	var found []assigned
	snapshots := map[[sha256.Size]byte]string{}
	var digests [][]byte
	var row assigned
	var digest []byte
	if _, err := pgx.ForEachRow(rows, []any{&row.device, &row.revision, &digest, &row.snapshotID, &row.at}, func() error {
		if row.revision <= 0 || len(digest) != sha256.Size || row.snapshotID == "" || row.at.IsZero() {
			return ErrPolicyUnavailable
		}
		copy(row.digest[:], digest)
		if snapshot, seen := snapshots[row.digest]; !seen {
			snapshots[row.digest] = row.snapshotID
			digests = append(digests, bytes.Clone(digest))
		} else if snapshot != row.snapshotID {
			return ErrPolicyUnavailable
		}
		found = append(found, row)
		return nil
	}); err != nil {
		return nil, ErrPolicyUnavailable
	}
	if len(found) == 0 {
		return nil, nil
	}
	if rows, err = tx.Query(ctx, `SELECT manifest_digest,snapshot_id,canonical_document FROM version_lock_manifests WHERE manifest_digest=ANY($1::bytea[])`, digests); err != nil {
		return nil, ErrPolicyUnavailable
	}
	var snapshotID string
	var canonicalManifest []byte
	read, err := pgx.ForEachRow(rows, []any{&digest, &snapshotID, &canonicalManifest}, func() error {
		if len(digest) != sha256.Size || snapshots[[sha256.Size]byte(digest)] != snapshotID || !validVersionLockManifest(digest, snapshotID, canonicalManifest) {
			return ErrPolicyUnavailable
		}
		return nil
	})
	if err != nil || read.RowsAffected() != int64(len(digests)) {
		return nil, ErrPolicyUnavailable
	}
	result := make(map[uuid.UUID]*protocol.VersionLockAssignmentV1, len(found))
	for _, row := range found {
		value := versionLockAssignment(uint64(row.revision), row.digest[:], row.snapshotID, row.at) // #nosec G115 -- checked positive when it was read.
		result[row.device] = &value
	}
	return result, nil
}

func validVersionLockManifest(digest []byte, snapshotID string, document []byte) bool {
	manifest, err := versionlock.DecodeManifest(document)
	if err != nil || manifest.Snapshot.ID != snapshotID {
		return false
	}
	canonical, canonicalDigest, err := versionlock.CanonicalManifest(manifest)
	return err == nil && bytes.Equal(canonical, document) && canonicalDigest == hex.EncodeToString(digest)
}

// The legacy signed_assignment blob has no registered public-key authority.
// Never promote its caller-controlled fields into policy-root-signed state.
// The immutable relational projections and joined manifest are the server
// authority; the effective-policy signature authenticates this assignment.
func versionLockAssignment(effectiveRevision uint64, manifestDigest []byte, snapshotID string, assignedAt time.Time) protocol.VersionLockAssignmentV1 {
	return protocol.VersionLockAssignmentV1{
		SchemaID: versionLockAssignmentSchemaID, SchemaVersion: 1,
		Semantic: "advisory-desired-state", RequiredConsumerCapability: protocol.VisibilityCapabilityV1,
		EffectiveRevision: effectiveRevision, ManifestDigest: hex.EncodeToString(manifestDigest),
		SnapshotID: snapshotID, IssuedAt: assignedAt.UTC().Format(time.RFC3339Nano),
	}
}

func buildEffectiveTransport(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, effectiveRevision uint64, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, payload protocol.EffectivePolicyPayloadV2, canonical []byte, assignment *protocol.VersionLockAssignmentV1, ceilings []protocol.VersionCeilingV1) (signedEffectiveTransport, error) {
	issuedAt := now.Unix()
	if issuedAt < 0 || baseline.Revision <= 0 || effectiveRevision == 0 || baseline.SigningEpoch <= 0 || uint64(baseline.SigningEpoch) != root.Epoch || !validSealedSigningRoot(root) {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	if len(ceilings) > 0 {
		return buildEffectiveTransportV4(instanceID, deviceID, baseline, payload, ceilings, effectiveRevision, root, privateKey, now, assignment)
	}
	if assignment != nil {
		return buildEffectiveTransportV3(instanceID, deviceID, baseline, payload, effectiveRevision, root, privateKey, now, *assignment)
	}
	payloadDigest := sha256.Sum256(canonical)
	bundle := protocol.EffectivePolicyBundleV2{
		SchemaID: effectivePolicySchemaID, ProtocolVersion: policyProtocolVersion,
		InstanceID: instanceID.String(), DeviceID: deviceID.String(), BaselineRevision: uint64(baseline.Revision),
		EffectiveRevision: effectiveRevision, SigningKeyEpoch: root.Epoch, IssuedAt: uint64(issuedAt),
		Payload: payload, CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(payloadDigest[:]),
		CanonicalPayloadLength: uint64(len(canonical)),
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{
		InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, BaselineRevision: bundle.BaselineRevision,
		EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch, IssuedAt: bundle.IssuedAt,
		CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength,
	}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV2(envelope)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	signature, err := signPolicyBytes(privateKey, signedBytes)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	transport, err := json.Marshal(bundle)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(transport)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	publicKey := base64.RawURLEncoding.EncodeToString(root.PublicKey)
	verified, err := protocol.VerifyEffectivePolicySignatureV2(publicKey, decoded.Signatures[0].Signature, envelope)
	if err != nil || !verified {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelopeDigest, err := authenticatedEffectivePolicyEnvelopeDigest(signedBytes, bundle.Signatures)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(transport)
	return signedEffectiveTransport{
		transport: append([]byte(nil), transport...), canonicalPayloadDigest: append([]byte(nil), payloadDigest[:]...),
		authenticatedEnvelopeDigest: append([]byte(nil), envelopeDigest[:]...), transportDigest: append([]byte(nil), transportDigest[:]...),
	}, nil
}

func effectivePayloadV3(inherited protocol.EffectivePolicyPayloadV2, assignment protocol.VersionLockAssignmentV1) protocol.EffectivePolicyPayloadV3 {
	payload := protocol.EffectivePolicyPayloadV3{SchemaRevision: effectivePolicyPayloadSchemaV3, Formulae: inherited.Formulae, Casks: inherited.Casks, AdministratorContact: inherited.AdministratorContact, UpgradeSafety: inherited.UpgradeSafety, VersionLockAssignment: &assignment}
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

func buildEffectiveTransportV3(instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, inherited protocol.EffectivePolicyPayloadV2, effectiveRevision uint64, root sealedSigningRoot, privateKey *ecdsa.PrivateKey, now time.Time, assignment protocol.VersionLockAssignmentV1) (signedEffectiveTransport, error) {
	issuedAt := now.Unix()
	if baseline.Revision <= 0 || issuedAt < 0 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	baselineRevision := uint64(baseline.Revision) // #nosec G115 -- positivity is checked immediately above.
	payload := effectivePayloadV3(inherited, assignment)
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV3(payload)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	bundle := protocol.EffectivePolicyBundleV3{SchemaID: effectivePolicySchemaIDV3, ProtocolVersion: 3, InstanceID: instanceID.String(), DeviceID: deviceID.String(), BaselineRevision: baselineRevision, EffectiveRevision: effectiveRevision, SigningKeyEpoch: root.Epoch, IssuedAt: uint64(issuedAt), Payload: payload, CanonicalPayloadSHA256: base64.RawURLEncoding.EncodeToString(digest[:]), CanonicalPayloadLength: uint64(len(canonical))}
	// The generated v3 helper validates signature shape even though signatures
	// are not part of its preimage. Seed a valid low-S P1363 shape first.
	placeholder := make([]byte, 64)
	placeholder[31], placeholder[63] = 1, 1
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: base64.RawURLEncoding.EncodeToString(placeholder)}}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV3(bundle, []string{protocol.VisibilityCapabilityV1})
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	signature, err := signPolicyBytes(privateKey, signedBytes)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	bundle.Signatures = []protocol.EffectivePolicySignatureV2{{Epoch: root.Epoch, Signature: signature}}
	// Use the canonical payload on the wire so omitempty cannot drop an
	// explicit empty term and break the signed digest.
	type bundleWithoutMethods protocol.EffectivePolicyBundleV3
	transport, err := json.Marshal(struct {
		Payload json.RawMessage `json:"payload"`
		*bundleWithoutMethods
	}{Payload: canonical, bundleWithoutMethods: (*bundleWithoutMethods)(&bundle)})
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV3(transport, []string{protocol.VisibilityCapabilityV1})
	if err != nil || len(decoded.Signatures) != 1 {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV3(base64.RawURLEncoding.EncodeToString(root.PublicKey), decoded.Signatures[0].Signature, decoded, []string{protocol.VisibilityCapabilityV1})
	if err != nil || !verified {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	envelopeDigest, err := authenticatedEffectivePolicyEnvelopeDigest(signedBytes, bundle.Signatures)
	if err != nil {
		return signedEffectiveTransport{}, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(transport)
	return signedEffectiveTransport{transport: transport, canonicalPayloadDigest: digest[:], authenticatedEnvelopeDigest: envelopeDigest[:], transportDigest: transportDigest[:]}, nil
}

func authenticatedEffectivePolicyEnvelopeDigest(signedBytes []byte, signatures []protocol.EffectivePolicySignatureV2) ([sha256.Size]byte, error) {
	if len(signedBytes) == 0 || len(signatures) == 0 {
		return [sha256.Size]byte{}, ErrPolicyUnavailable
	}
	canonicalSignatures, err := json.Marshal(signatures)
	if err != nil {
		return [sha256.Size]byte{}, ErrPolicyUnavailable
	}
	authenticatedEnvelope := make([]byte, 0, len(signedBytes)+len(canonicalSignatures))
	authenticatedEnvelope = append(authenticatedEnvelope, signedBytes...)
	authenticatedEnvelope = append(authenticatedEnvelope, canonicalSignatures...)
	return sha256.Sum256(authenticatedEnvelope), nil
}
