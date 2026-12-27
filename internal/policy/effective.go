package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/baseline"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ErrReaderPairBusy preserves the retryable policy result when an enrolment
// writer holds the channel and the reader cannot safely wait.
var ErrReaderPairBusy = fmt.Errorf("reader enrolment pair is busy: %w", ErrPolicyUnavailable)

// EffectiveDelivery carries delivery metadata outside the signed transport.
type EffectiveDelivery struct {
	Transport  []byte
	DeliveryID *uuid.UUID
}

func (service *Service) Effective(ctx context.Context, sessionToken endpoint.SessionTokenDigest) ([]byte, error) {
	result, err := service.EffectiveForDelivery(ctx, sessionToken)
	return result.Transport, err
}

// EffectiveForDelivery returns the exact transport and optional scoped ID only
// once the authenticated fetch transaction has committed.
func (service *Service) EffectiveForDelivery(ctx context.Context, sessionToken endpoint.SessionTokenDigest) (EffectiveDelivery, error) {
	if service == nil || service.pool == nil || service.keys == nil || service.appender == nil || ctx == nil || len(sessionToken) != sha256.Size {
		return EffectiveDelivery{}, ErrPolicyUnavailable
	}
	token := append(endpoint.SessionTokenDigest(nil), sessionToken...)
	var result EffectiveDelivery
	policyNotFound := false
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		queries := policydb.New(tx)
		instanceRow, err := queries.LockPolicyInstance(ctx)
		if err != nil {
			return store.QueryFailure(err, ErrPolicyUnavailable)
		}
		instanceID, _, err := policyInstance(instanceRow)
		if err != nil {
			return err
		}
		state, err := LockStateForShare(ctx, tx)
		if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch < 0 {
			return store.QueryFailure(err, ErrPolicyUnavailable)
		}
		session, err := lockPolicyDeviceSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return store.ExpectedRollback(ErrPolicyUnauthorized)
		}
		if err != nil || !validPolicyDeviceSession(session) {
			return store.QueryFailure(err, ErrPolicyUnavailable)
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return store.QueryFailure(err, ErrPolicyUnavailable)
		}
		if !policyTimestampAfter(session.IdleExpiresAt, now) || !policyTimestampAfter(session.AbsoluteExpiresAt, now) {
			return store.ExpectedRollback(ErrPolicyUnauthorized)
		}
		reader, err := newReaderProjectionV1(session.ReaderCapabilities)
		if err != nil {
			return err
		}
		if state.ActiveSigningEpoch == 0 {
			return ErrPolicyUnavailable
		}
		var pair setupbinding.Binding
		if reader.groupCapabilities != nil || reader.combinedCapabilities != nil {
			pair, err = lockGroupReaderPair(ctx, tx, session)
			if err == ErrReaderPairBusy || err == ErrPolicyUnauthorized { //nolint:errorlint // Only direct refusals are expected rollbacks.
				return store.ExpectedRollback(err)
			}
			if err != nil {
				return err
			}
		}
		selected, err := selectPolicyBaseline(ctx, tx, queries, state.CurrentBaselineRevision, uuid.UUID(session.DeviceID.Bytes))
		if errors.Is(err, ErrPolicyNotFound) {
			policyNotFound = true
			return nil
		}
		if err != nil {
			return store.QueryFailure(err, ErrPolicyUnavailable)
		}
		baseline := selected.baseline
		if !baseline.ID.Valid || baseline.Revision <= 0 || baseline.SigningEpoch <= 0 || !baseline.ActivatedAt.Valid || len(baseline.CanonicalPayload) == 0 || len(baseline.CanonicalPayloadDigest) != sha256.Size {
			return ErrPolicyUnavailable
		}
		signer, err := service.openSigner(ctx, queries, instanceID, baseline.SigningEpoch)
		if err != nil {
			return err
		}
		deviceID := uuid.UUID(session.DeviceID.Bytes)
		issued, err := service.issueEffectiveBundle(ctx, tx, queries, instanceID, deviceID, baseline, signer.root, signer.key, now, reader)
		if err != nil {
			return err
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, deviceID.String()); err != nil {
			return store.QueryFailure(err, ErrPolicyUnavailable)
		}
		binding, eligibility, err := setupbinding.Probe(ctx, tx, pgconv.UUID(deviceID))
		if err != nil {
			return fmt.Errorf("attribute policy delivery: %w", err)
		}
		if err := recordPolicyDelivery(ctx, tx, deviceID, issued, baseline.Revision, selected, now, binding); err != nil {
			return err
		}
		if eligibility == setupbinding.Eligible {
			id, err := recordScopedPolicyDelivery(ctx, tx, deviceID, issued.revision, now, binding)
			if err != nil {
				return err
			}
			result.DeliveryID = &id
		}
		if reader.attributeScripts {
			if err := recordAttributeDelivery(ctx, tx, instanceID, session, issued); err != nil {
				return err
			}
		}
		if reader.groupCapabilities != nil {
			if err := recordGroupDelivery(ctx, tx, instanceID, session, issued, "projection", pair); err != nil {
				return err
			}
		}
		if reader.combinedCapabilities != nil {
			if err := recordGroupDelivery(ctx, tx, instanceID, session, issued, "combined", pair); err != nil {
				return err
			}
		}
		result.Transport = issued.transport
		return nil
	})
	if err != nil {
		switch {
		case err == ErrReaderPairBusy: //nolint:errorlint // A joined rollback failure must not be reported as contention.
			return EffectiveDelivery{}, err
		case ctx.Err() != nil && errors.Is(err, ctx.Err()):
			return EffectiveDelivery{}, store.QueryFailure(ctx.Err(), ErrPolicyUnavailable)
		case errors.Is(err, ErrPolicyUnauthorized):
			return EffectiveDelivery{}, ErrPolicyUnauthorized
		case errors.Is(err, ErrPolicyNotFound):
			return EffectiveDelivery{}, ErrPolicyNotFound
		default:
			return EffectiveDelivery{}, ErrPolicyUnavailable
		}
	}
	if policyNotFound {
		return EffectiveDelivery{}, ErrPolicyNotFound
	}
	result.Transport = append([]byte(nil), result.Transport...)
	return result, nil
}

type selectedPolicyBaseline struct {
	baseline      policydb.PolicyBaseline
	kind          string
	groupID       *uuid.UUID
	groupRevision int64
}

// SelectedCoordinates are the immutable policy coordinates currently
// authoritative for one device. Downstream command and catalogue paths use
// this same selector resolution as Effective so scoped authority cannot be
// silently rebound to the fleet fallback.
type SelectedCoordinates struct {
	BaselineRevision int64
	SigningEpoch     int64
	Kind             string
	GroupID          *uuid.UUID
}

// LockSelectedCoordinates locks policy_state in shared mode (serializing with
// policy activation and writers while allowing concurrent readers) and resolves
// device, highest-priority group, then fleet.
func LockSelectedCoordinates(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (SelectedCoordinates, error) {
	if ctx == nil || tx == nil || deviceID == uuid.Nil {
		return SelectedCoordinates{}, ErrPolicyUnavailable
	}
	queries := policydb.New(tx)
	state, err := LockStateForShare(ctx, tx)
	if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch <= 0 {
		return SelectedCoordinates{}, ErrPolicyUnavailable
	}
	selected, err := selectPolicyBaseline(ctx, tx, queries, state.CurrentBaselineRevision, deviceID)
	if err != nil {
		return SelectedCoordinates{}, err
	}
	if selected.baseline.Revision <= 0 || selected.baseline.SigningEpoch <= 0 {
		return SelectedCoordinates{}, ErrPolicyUnavailable
	}
	var groupID *uuid.UUID
	if selected.groupID != nil {
		value := *selected.groupID
		groupID = &value
	}
	return SelectedCoordinates{
		BaselineRevision: selected.baseline.Revision,
		SigningEpoch:     selected.baseline.SigningEpoch,
		Kind:             selected.kind,
		GroupID:          groupID,
	}, nil
}

// LockSelectedCoordinatesMany resolves selected coordinates for a set of
// devices under an exclusive policy_state lock, in a number of statements that
// does not depend on how many there are. A device that follows no policy has no
// entry. Creation, campaign and scheduler callers keep exclusive mode; callers
// that already hold or only need shared mode must use
// LockSelectedCoordinatesManyShared so one transaction never upgrades locks.
func LockSelectedCoordinatesMany(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID) (map[uuid.UUID]SelectedCoordinates, error) {
	if ctx == nil || tx == nil || len(deviceIDs) == 0 {
		return nil, ErrPolicyUnavailable
	}
	state, err := LockStateForUpdate(ctx, tx)
	if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch <= 0 {
		return nil, ErrPolicyUnavailable
	}
	return selectCoordinatesMany(ctx, tx, deviceIDs, state.CurrentBaselineRevision, state.ActiveSigningEpoch)
}

// LockSelectedCoordinatesManyShared is LockSelectedCoordinatesMany in shared
// policy_state mode, for delivery-time readers that must not block concurrent
// devices or upgrade an existing shared policy_state lock to FOR UPDATE (#126).
func LockSelectedCoordinatesManyShared(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID) (map[uuid.UUID]SelectedCoordinates, error) {
	if ctx == nil || tx == nil || len(deviceIDs) == 0 {
		return nil, ErrPolicyUnavailable
	}
	state, err := LockStateForShare(ctx, tx)
	if err != nil || state.CurrentBaselineRevision < 0 || state.ActiveSigningEpoch <= 0 {
		return nil, ErrPolicyUnavailable
	}
	return selectCoordinatesMany(ctx, tx, deviceIDs, state.CurrentBaselineRevision, state.ActiveSigningEpoch)
}

func selectCoordinatesMany(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID, currentBaselineRevision, activeSigningEpoch int64) (map[uuid.UUID]SelectedCoordinates, error) {
	selections, err := baseline.SelectMany(ctx, tx, currentBaselineRevision, deviceIDs)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	epochs, err := deviceSigningEpochs(ctx, tx, deviceIDs, activeSigningEpoch)
	if err != nil {
		return nil, err
	}
	result := make(map[uuid.UUID]SelectedCoordinates, len(deviceIDs))
	for deviceID, epoch := range epochs {
		selected := selections[deviceID]
		if selected.Revision == 0 {
			continue
		}
		if selected.Revision < 0 || epoch <= 0 {
			return nil, ErrPolicyUnavailable
		}
		result[deviceID] = SelectedCoordinates{BaselineRevision: selected.Revision, SigningEpoch: epoch, Kind: selected.Kind, GroupID: selected.GroupID}
	}
	return result, nil
}

// deviceSigningEpochs makes the same choice of key as GetPolicyDeviceSigningEpoch
// for a set of devices, in one statement.
func deviceSigningEpochs(ctx context.Context, tx pgx.Tx, deviceIDs []uuid.UUID, activeEpoch int64) (map[uuid.UUID]int64, error) {
	rows, err := tx.Query(ctx, `SELECT device.id, COALESCE(
			(SELECT entitlement.expected_policy_key_epoch FROM policy_bootstrap_entitlements AS entitlement
			 WHERE entitlement.device_id = device.id),
			(SELECT bundle.signing_epoch FROM policy_effective_bundles AS bundle
			 WHERE bundle.device_id = device.id ORDER BY bundle.effective_revision DESC LIMIT 1),
			$2::bigint)
		FROM unnest($1::uuid[]) AS device(id)`, deviceIDs, activeEpoch)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	epochs := make(map[uuid.UUID]int64, len(deviceIDs))
	var deviceID uuid.UUID
	var epoch int64
	if _, err := pgx.ForEachRow(rows, []any{&deviceID, &epoch}, func() error {
		epochs[deviceID] = epoch
		return nil
	}); err != nil {
		return nil, ErrPolicyUnavailable
	}
	return epochs, nil
}

// IssuedPolicy is one policy that the server issued to a device.
type IssuedPolicy struct {
	Revision int64
	Envelope []byte
}

// IssuedPolicies reads the newest policy issued to each device for the baseline
// and key it follows. A device without one has no entry.
func IssuedPolicies(ctx context.Context, tx pgx.Tx, coordinates map[uuid.UUID]SelectedCoordinates) (map[uuid.UUID]IssuedPolicy, error) {
	ids := make([]uuid.UUID, 0, len(coordinates))
	revisions, epochs := make([]int64, 0, len(coordinates)), make([]int64, 0, len(coordinates))
	for id, selected := range coordinates {
		ids, revisions, epochs = append(ids, id), append(revisions, selected.BaselineRevision), append(epochs, selected.SigningEpoch)
	}
	rows, err := tx.Query(ctx, `SELECT wanted.device_id, bundle.effective_revision, bundle.authenticated_envelope_digest
		FROM unnest($1::uuid[],$2::bigint[],$3::bigint[]) AS wanted(device_id,baseline_revision,signing_epoch)
		CROSS JOIN LATERAL (
			SELECT effective_revision, authenticated_envelope_digest FROM policy_effective_bundles
			WHERE device_id=wanted.device_id AND baseline_revision=wanted.baseline_revision AND signing_epoch=wanted.signing_epoch
			ORDER BY effective_revision DESC LIMIT 1
		) AS bundle`, ids, revisions, epochs)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	result := make(map[uuid.UUID]IssuedPolicy, len(coordinates))
	var id uuid.UUID
	var issued IssuedPolicy
	if _, err := pgx.ForEachRow(rows, []any{&id, &issued.Revision, &issued.Envelope}, func() error {
		if issued.Revision <= 0 || len(issued.Envelope) == 0 {
			return ErrPolicyUnavailable
		}
		result[id] = IssuedPolicy{Revision: issued.Revision, Envelope: bytes.Clone(issued.Envelope)}
		return nil
	}); err != nil {
		return nil, ErrPolicyUnavailable
	}
	return result, nil
}

// selectPolicyBaseline returns the baseline one Mac follows, with SigningEpoch
// set to the key that Mac accepts. The stored epoch only records which key was
// active at publication: after a key change, Macs on either key follow the same
// baseline.
func selectPolicyBaseline(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, fleetRevision int64, deviceID uuid.UUID) (selectedPolicyBaseline, error) {
	selected, err := baseline.Select(ctx, tx, fleetRevision, deviceID)
	if err != nil {
		return selectedPolicyBaseline{}, ErrPolicyUnavailable
	}
	if selected.Revision == 0 {
		return selectedPolicyBaseline{}, ErrPolicyNotFound
	}
	current, err := queries.GetCurrentPolicyBaseline(ctx, selected.Revision)
	if err != nil {
		return selectedPolicyBaseline{}, err
	}
	current.SigningEpoch, err = queries.GetPolicyDeviceSigningEpoch(ctx, pgconv.UUID(deviceID))
	return selectedPolicyBaseline{baseline: current, kind: selected.Kind, groupID: selected.GroupID, groupRevision: selected.GroupRevision}, err
}

func recordPolicyDelivery(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, issued issuedEffectiveBundle, baselineRevision int64, selected selectedPolicyBaseline, deliveredAt time.Time, binding setupbinding.Binding) error {
	if err := recordFirstPolicyDelivery(ctx, tx, deviceID, issued, baselineRevision, deliveredAt, binding); err != nil {
		return err
	}

	// Brewfile history is optional enrichment.  Its absence must not suppress
	// the revision-keyed delivery record above.
	var group any
	if selected.groupID != nil {
		group = *selected.groupID
	}
	_, err := tx.Exec(ctx, `
		INSERT INTO brewfile_execution_history(id,brewfile_id,endpoint_id,policy_revision,effective_revision,event,selector_kind,selector_group_id,recorded_at)
		SELECT $1,id,$2,$3,$4,'policy-delivered',$5,$6,$7 FROM brewfiles WHERE compiled_policy_revision=$3
		ON CONFLICT DO NOTHING`, uuid.New(), deviceID, baselineRevision, issued.revision, selected.kind, group, deliveredAt)
	if err != nil {
		return fmt.Errorf("record Brewfile delivery: %w", err)
	}
	return nil
}

// The caller holds the endpoint's policy head lock. Only fresh or genuinely
// preissued bundles can bind the legacy row on the first authenticated fetch.
func recordFirstPolicyDelivery(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, issued issuedEffectiveBundle, baselineRevision int64, deliveredAt time.Time, binding setupbinding.Binding) error {
	if issued.preissued {
		exists, err := policyDeliveryExists(ctx, tx, deviceID, issued.revision)
		if err != nil || exists {
			return err
		}
	}

	if !issued.fresh && !issued.preissued {
		binding = setupbinding.Binding{}
	}
	// The exact endpoint/revision insert is the fence, even when the first
	// fetch could not bind. An existing delivery is never upgraded.
	tag, err := tx.Exec(ctx, `
		INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at,setup_enrolment_id,setup_authentication_generation)
		VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT (endpoint_id,effective_revision) DO NOTHING`, deviceID, issued.revision, baselineRevision, deliveredAt, binding.Enrolment, binding.Generation)
	if err != nil {
		return fmt.Errorf("record policy delivery: %w", err)
	}
	if tag.RowsAffected() == 0 {
		exists, err := policyDeliveryExists(ctx, tx, deviceID, issued.revision)
		if err != nil {
			return err
		}
		if !exists {
			return errors.New("record policy delivery: insert affected no rows")
		}
	}
	return nil
}

// The endpoint/head locks serialize fetches for this tuple. Read a winner
// without rewriting it. An insert conflict after a miss is an error (notably
// a UUID collision), never an instruction to use another tuple's ID.
func recordScopedPolicyDelivery(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, at time.Time, binding setupbinding.Binding) (uuid.UUID, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT delivery_id FROM policy_setup_deliveries
 WHERE endpoint_id=$1 AND effective_revision=$2 AND enrolment_id=$3 AND authentication_generation=$4`, deviceID, revision, binding.Enrolment, binding.Generation).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, fmt.Errorf("read scoped policy delivery: %w", err)
	}
	id, err = uuid.NewRandom()
	if err != nil {
		return uuid.Nil, fmt.Errorf("allocate scoped policy delivery: %w", err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO policy_setup_deliveries(delivery_id,endpoint_id,effective_revision,enrolment_id,authentication_generation,delivered_at)
 VALUES($1,$2,$3,$4,$5,$6)`, id, deviceID, revision, binding.Enrolment, binding.Generation, at)
	if err != nil {
		return uuid.Nil, fmt.Errorf("record scoped policy delivery: %w", err)
	}
	return id, nil
}

func policyDeliveryExists(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64) (bool, error) {
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=$2)`, deviceID, revision).Scan(&exists); err != nil {
		return false, fmt.Errorf("verify policy delivery: %w", err)
	}
	return exists, nil
}

var errUpgradeSafetyProjectionChanged = errors.New("effective upgrade-safety projection changed")

type effectivePayloadProjection struct {
	canonical          []byte
	withoutSafety      []byte
	inventoryDependent bool
}

// match is called only after authenticating the stored bundle. A valid old
// bundle with different safety fields is a cache miss only if every other
// inherited v2 term still matches this baseline's projection.
func (projection effectivePayloadProjection) match(stored protocol.EffectivePolicyPayloadV2) error {
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(stored)
	if err != nil {
		return ErrPolicyUnavailable
	}
	if bytes.Equal(canonical, projection.canonical) {
		return nil
	}
	if projection.inventoryDependent {
		stored.UpgradeSafety = nil
		withoutSafety, err := protocol.CanonicalizeEffectivePolicyPayloadV2(stored)
		if err == nil && bytes.Equal(withoutSafety, projection.withoutSafety) {
			return errUpgradeSafetyProjectionChanged
		}
	}
	return ErrPolicyUnavailable
}

// validateStoredEffectiveBundleIdentity also returns the checked Unix issue time for wire comparisons.
func validateStoredEffectiveBundleIdentity(stored policydb.PolicyEffectiveBundle, highest int64, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, reader readerProjectionV1) (uint64, error) {
	if !stored.DeviceID.Valid || uuid.UUID(stored.DeviceID.Bytes) != deviceID || stored.EffectiveRevision <= 0 || stored.EffectiveRevision != highest || stored.BaselineRevision <= 0 || stored.SigningEpoch <= 0 ||
		stored.BaselineRevision != baseline.Revision || stored.SigningEpoch != baseline.SigningEpoch || !bytes.Equal(stored.ReaderCapabilitySetDigest, reader.digest[:]) ||
		!stored.IssuedAt.Valid || stored.IssuedAt.InfinityModifier != pgtype.Finite || len(stored.CanonicalPayloadDigest) != sha256.Size || len(stored.AuthenticatedEnvelopeDigest) != sha256.Size ||
		len(stored.Transport) == 0 || len(stored.TransportDigest) != sha256.Size {
		return 0, ErrPolicyUnavailable
	}
	if uint64(stored.SigningEpoch) != root.Epoch {
		return 0, ErrPolicyUnavailable
	}
	transportDigest := sha256.Sum256(stored.Transport)
	if !bytes.Equal(transportDigest[:], stored.TransportDigest) {
		return 0, ErrPolicyUnavailable
	}
	issuedAt := stored.IssuedAt.Time.Unix()
	if issuedAt < 0 {
		return 0, ErrPolicyUnavailable
	}
	return uint64(issuedAt), nil
}

func validateStoredEffectiveBundle(stored policydb.PolicyEffectiveBundle, highest int64, instanceID, deviceID uuid.UUID, baseline policydb.PolicyBaseline, root sealedSigningRoot, reader readerProjectionV1, projection effectivePayloadProjection, ceilings []protocol.VersionCeilingV1) ([]byte, error) {
	issuedAt, err := validateStoredEffectiveBundleIdentity(stored, highest, deviceID, baseline, root, reader)
	if err != nil {
		return nil, err
	}
	baselineRevision := uint64(stored.BaselineRevision)   // #nosec G115 -- validated positive above.
	effectiveRevision := uint64(stored.EffectiveRevision) // #nosec G115 -- validated positive above.
	signingEpoch := uint64(stored.SigningEpoch)           // #nosec G115 -- validated positive above.
	if len(ceilings) > 0 {
		return validateStoredEffectiveBundleV4(stored, instanceID, deviceID, baselineRevision, effectiveRevision, issuedAt, root, projection, ceilings)
	}
	decoded, err := protocol.DecodeEffectivePolicyTransportV2(stored.Transport)
	if err != nil {
		return validateStoredEffectiveBundleV3(stored, instanceID, deviceID, baselineRevision, effectiveRevision, issuedAt, root, projection)
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV2(decoded.Payload)
	if err != nil || decoded.CanonicalPayloadLength != uint64(len(canonical)) {
		return nil, ErrPolicyUnavailable
	}
	payloadDigest := sha256.Sum256(canonical)
	if !bytes.Equal(stored.CanonicalPayloadDigest, payloadDigest[:]) || decoded.InstanceID != instanceID.String() || decoded.DeviceID != deviceID.String() ||
		decoded.BaselineRevision != baselineRevision || decoded.EffectiveRevision != effectiveRevision ||
		decoded.SigningKeyEpoch != signingEpoch || decoded.IssuedAt != issuedAt ||
		decoded.CanonicalPayloadSHA256 != base64.RawURLEncoding.EncodeToString(payloadDigest[:]) || len(decoded.Signatures) != 1 || decoded.Signatures[0].Epoch != root.Epoch {
		return nil, ErrPolicyUnavailable
	}
	envelope := protocol.EffectivePolicySignedEnvelopeV2{
		InstanceID: decoded.InstanceID, DeviceID: decoded.DeviceID, BaselineRevision: decoded.BaselineRevision,
		EffectiveRevision: decoded.EffectiveRevision, SigningKeyEpoch: decoded.SigningKeyEpoch, IssuedAt: decoded.IssuedAt,
		CanonicalPayloadSHA256: decoded.CanonicalPayloadSHA256, CanonicalPayloadLength: decoded.CanonicalPayloadLength,
	}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV2(envelope)
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	envelopeDigest, err := authenticatedEffectivePolicyEnvelopeDigest(signedBytes, decoded.Signatures)
	if err != nil || !bytes.Equal(envelopeDigest[:], stored.AuthenticatedEnvelopeDigest) {
		return nil, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV2(base64.RawURLEncoding.EncodeToString(root.PublicKey), decoded.Signatures[0].Signature, envelope)
	if err != nil || !verified {
		return nil, ErrPolicyUnavailable
	}
	if err := projection.match(decoded.Payload); err != nil {
		return nil, err
	}
	return append([]byte(nil), stored.Transport...), nil
}

// validateStoredEffectiveBundleV3 runs after the common stored-row checks.
func validateStoredEffectiveBundleV3(stored policydb.PolicyEffectiveBundle, instanceID, deviceID uuid.UUID, baselineRevision, effectiveRevision, issuedAt uint64, root sealedSigningRoot, projection effectivePayloadProjection) ([]byte, error) {
	decoded, err := protocol.DecodeEffectivePolicyTransportV3(stored.Transport, []string{protocol.VisibilityCapabilityV1})
	if err != nil || decoded.InstanceID != instanceID.String() || decoded.DeviceID != deviceID.String() || decoded.BaselineRevision != baselineRevision || decoded.EffectiveRevision != effectiveRevision || decoded.SigningKeyEpoch != root.Epoch || decoded.IssuedAt != issuedAt || len(decoded.Signatures) != 1 || decoded.Signatures[0].Epoch != root.Epoch || decoded.Payload.VersionLockAssignment == nil {
		return nil, ErrPolicyUnavailable
	}
	canonical, err := protocol.CanonicalizeEffectivePolicyPayloadV3(decoded.Payload)
	if err != nil || uint64(len(canonical)) != decoded.CanonicalPayloadLength {
		return nil, ErrPolicyUnavailable
	}
	digest := sha256.Sum256(canonical)
	if !bytes.Equal(digest[:], stored.CanonicalPayloadDigest) || decoded.CanonicalPayloadSHA256 != base64.RawURLEncoding.EncodeToString(digest[:]) {
		return nil, ErrPolicyUnavailable
	}
	inherited := protocol.EffectivePolicyPayloadV2{SchemaRevision: effectivePolicyPayloadSchema, Formulae: decoded.Payload.Formulae, Casks: decoded.Payload.Casks, AdministratorContact: decoded.Payload.AdministratorContact, UpgradeSafety: decoded.Payload.UpgradeSafety}
	if decoded.Payload.ForbiddenLicences != nil {
		inherited.ForbiddenLicences = &decoded.Payload.ForbiddenLicences
	}
	if decoded.Payload.ForbiddenPackages != nil {
		inherited.ForbiddenPackages = &decoded.Payload.ForbiddenPackages
	}
	if decoded.Payload.AllowedTaps != nil {
		inherited.AllowedTaps = &decoded.Payload.AllowedTaps
	}
	signedBytes, err := protocol.BuildEffectivePolicySignedBytesV3(decoded, []string{protocol.VisibilityCapabilityV1})
	if err != nil {
		return nil, ErrPolicyUnavailable
	}
	envelopeDigest, err := authenticatedEffectivePolicyEnvelopeDigest(signedBytes, decoded.Signatures)
	if err != nil || !bytes.Equal(envelopeDigest[:], stored.AuthenticatedEnvelopeDigest) {
		return nil, ErrPolicyUnavailable
	}
	verified, err := protocol.VerifyEffectivePolicySignatureV3(base64.RawURLEncoding.EncodeToString(root.PublicKey), decoded.Signatures[0].Signature, decoded, []string{protocol.VisibilityCapabilityV1})
	if err != nil || !verified {
		return nil, ErrPolicyUnavailable
	}
	if err := projection.match(inherited); err != nil {
		return nil, err
	}
	return append([]byte(nil), stored.Transport...), nil
}
