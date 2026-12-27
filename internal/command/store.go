package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/versionceiling"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/scheduledb"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type Store struct {
	pool     *pgxpool.Pool
	appender audit.Appender
	// policyKeys tells a lost policy signing key from one that still opens.
	policyKeys policyservice.WrappingKeyProvider
}

func NewStore(pool *pgxpool.Pool, appenders ...audit.Appender) *Store {
	appender := audit.Appender(audit.NewPostgresAppender())
	if len(appenders) == 1 {
		appender = appenders[0]
	} else if len(appenders) > 1 {
		appender = nil
	}
	return &Store{pool: pool, appender: appender}
}

// WithPolicyKeys lets the store try the policy signing keys. Without it, every
// key before a change that was not signed counts as lost.
func (service *Store) WithPolicyKeys(keys policyservice.WrappingKeyProvider) *Store {
	service.policyKeys = keys
	return service
}

// LeaveOutLostKeyMacs splits off the Macs whose policy signing key was lost.
func (service *Store) LeaveOutLostKeyMacs(ctx context.Context, tx pgx.Tx, macs []uuid.UUID) ([]uuid.UUID, []policyservice.LeftOutMac, error) {
	return policyservice.LeaveOutLostKeyMacs(ctx, tx, service.policyKeys, macs)
}

func (service *Store) Create(ctx context.Context, input CreateInput) (CreateResult, error) {
	return service.create(ctx, input, nil)
}

// TargetSelectionResolver resolves an exact, already-authorized targeting
// coordinate inside the operation creation transaction.
type TargetSelectionResolver func(context.Context, pgx.Tx) ([]string, *GroupProvenance, error)

// CreateResolved is the group-targeted creation path. Current session
// authority is re-established before resolver runs, and materialization shares
// that transaction so membership cannot change between resolution and freeze.
func (service *Store) CreateResolved(ctx context.Context, input CreateInput, resolver TargetSelectionResolver) (CreateResult, error) {
	if resolver == nil {
		return CreateResult{}, ErrInvalid
	}
	return service.create(ctx, input, resolver)
}

// CreateRevalidated checks an existing idempotency receipt before consulting
// mutable evidence. A new request then re-establishes fresh operation authority,
// resolves that evidence, and materializes in the same read-write transaction.
func (service *Store) CreateRevalidated(ctx context.Context, input CreateInput, resolver RevalidationResolver) (CreateResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil || resolver == nil {
		return CreateResult{}, ErrInvalid
	}
	materialize := MaterializeInput{Agent: input.Agent,
		CreatorUserID: input.OwnerUserID, IdempotencyDigest: input.IdempotencyDigest,
		RequestFingerprint: input.RequestFingerprint, Operation: input.Operation, Target: input.Target,
		CaskUpgradePolicy: input.CaskUpgradePolicy, TargetEndpointIDs: input.TargetEndpointIDs,
	}
	ownerID, targetIDs, err := normalizeMaterialization(materialize)
	if err != nil {
		return CreateResult{}, err
	}
	sessionID, err := SessionOrAgentID(input.Agent, input.SessionID)
	if err != nil {
		return CreateResult{}, ErrForbidden
	}
	var result CreateResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		var fingerprint []byte
		var storedOperation uuid.UUID
		err := tx.QueryRow(ctx, `SELECT request_fingerprint,operation_id FROM operation_create_receipts WHERE idempotency_digest=$1`, input.IdempotencyDigest).Scan(&fingerprint, &storedOperation)
		replayed := err == nil
		if replayed {
			if !bytes.Equal(fingerprint, input.RequestFingerprint) {
				return ErrConflict
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCreate); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if err := requireOperationTargetScope(ctx, tx, input.Agent, ownerID, sessionID, now, nil, targetIDs); err != nil {
			return err
		}
		if replayed {
			result, err = loadCreateResult(ctx, tx, storedOperation)
			if err == nil {
				result.Replayed = true
			}
			return err
		}
		if err := service.LockMaterializationInTx(ctx, tx); err != nil {
			return err
		}
		state, err := policyservice.LockStateForUpdate(ctx, tx)
		if err != nil || state.CurrentBaselineRevision <= 0 || state.ActiveSigningEpoch <= 0 {
			return ErrUnavailable
		}
		coordinates := RevalidationCoordinates{
			BaselineRevision: state.CurrentBaselineRevision,
			SigningEpoch:     state.ActiveSigningEpoch,
		}
		if err := requireNoLinuxTarget(ctx, tx, targetIDs); err != nil {
			return err
		}
		if _, err := lockCreationTargets(ctx, tx, targetIDs); err != nil {
			return err
		}
		if err := resolver(ctx, tx, coordinates); err != nil {
			return err
		}
		if err := service.requireInstall(ctx, tx, input, ownerID, sessionID, now, targetIDs); err != nil {
			return err
		}
		result, err = service.MaterializeAuthorizedInTx(ctx, tx, now, materialize)
		if err != nil {
			return err
		}
		return recordAgentOperation(ctx, tx, result)
	})
	if err != nil {
		return CreateResult{}, err
	}
	return result, nil
}

func (service *Store) create(ctx context.Context, input CreateInput, resolver TargetSelectionResolver) (CreateResult, error) {
	materialize := MaterializeInput{Agent: input.Agent,
		CreatorUserID: input.OwnerUserID, IdempotencyDigest: input.IdempotencyDigest,
		RequestFingerprint: input.RequestFingerprint, Operation: input.Operation,
		Target: input.Target, CaskUpgradePolicy: input.CaskUpgradePolicy, TargetEndpointIDs: input.TargetEndpointIDs,
	}
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return CreateResult{}, ErrInvalid
	}
	ownerID, err := validateMaterializationBase(materialize)
	if err != nil {
		return CreateResult{}, err
	}
	if resolver == nil {
		if _, _, err := normalizeMaterialization(materialize); err != nil {
			return CreateResult{}, err
		}
	}
	sessionID, err := SessionOrAgentID(input.Agent, input.SessionID)
	if err != nil {
		return CreateResult{}, ErrForbidden
	}

	var result CreateResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCreate); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if resolver != nil {
			endpointIDs, provenance, err := resolver(ctx, tx)
			if err != nil {
				return err
			}
			// Filter mixed groups here. The materialisation check below
			// rejects a lone Linux member without a second platform read.
			materialize.TargetEndpointIDs = endpointIDs
			if len(endpointIDs) > 1 {
				materialize.TargetEndpointIDs, err = dropLinuxMembers(ctx, tx, endpointIDs)
				if err != nil {
					return err
				}
			}
			if provenance != nil {
				provenance.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, provenance.GroupID, provenance.Revision)
				if err != nil {
					return ErrUnavailable
				}
			}
			materialize.GroupProvenance = provenance
		}
		if materialize.GroupProvenance != nil || len(materialize.TargetEndpointIDs) > 0 {
			scopeTargets := make([]uuid.UUID, 0, len(materialize.TargetEndpointIDs))
			if materialize.GroupProvenance == nil {
				_, parsedTargets, err := normalizeMaterialization(materialize)
				if err != nil {
					return err
				}
				scopeTargets = parsedTargets
			}
			if err := requireOperationTargetScope(ctx, tx, input.Agent, ownerID, sessionID, now, materialize.GroupProvenance, scopeTargets); err != nil {
				return err
			}
		}
		// A direct request may use a session or a full-access agent
		// credential. Both passed the same operation grant check above.
		direct := resolver == nil
		persist, err := service.prepareMaterializationInTx(ctx, tx, now, materialize, direct)
		if err != nil {
			return err
		}
		_, targetIDs, err := normalizeMaterialization(materialize)
		if err != nil {
			return err
		}
		if err := service.requireInstall(ctx, tx, input, ownerID, sessionID, now, targetIDs); err != nil {
			return err
		}
		if result, err = persist(); err != nil {
			return err
		}
		return recordAgentOperation(ctx, tx, result)
	})
	if err != nil {
		return CreateResult{}, err
	}
	return result, nil
}

func resolveOperationActor(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time) (auth.Actor, error) {
	if agent != nil {
		principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, owner, auth.LockNone)
		if err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return auth.Actor{}, ErrForbidden
			}
			return auth.Actor{}, ErrUnavailable
		}
		return auth.Actor{Principal: principal, TokenUse: agent.AgentUseID()}, nil
	}
	principal, err := auth.ResolveSessionPrincipal(ctx, tx, owner, session, now, auth.LockNone)
	if err != nil {
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return auth.Actor{}, ErrForbidden
		}
		return auth.Actor{}, ErrUnavailable
	}
	return auth.Actor{Principal: principal}, nil
}

func requireOperationTargetScope(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, provenance *GroupProvenance, targetIDs []uuid.UUID) error {
	actor, err := resolveOperationActor(ctx, tx, agent, owner, session, now)
	if err != nil {
		return err
	}
	var targets []devicescope.Target
	if provenance != nil {
		groupID, err := canonicalUUID(provenance.GroupID)
		if err != nil {
			return ErrInvalid
		}
		targets = []devicescope.Target{{Kind: devicescope.TargetGroupRevision, ID: groupID, Revision: provenance.Revision}}
	} else {
		targets = make([]devicescope.Target, len(targetIDs))
		for i, id := range targetIDs {
			targets[i] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
		}
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("operations.create", authz.OperationsCreate), targets...)
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}

func (service *Store) requireInstall(ctx context.Context, tx pgx.Tx, input CreateInput, owner, session uuid.UUID, now time.Time, targets []uuid.UUID) error {
	served, _, err := service.LeaveOutLostKeyMacs(ctx, tx, targets)
	if err != nil {
		return ErrUnavailable
	}
	// Materialization refuses new work with no Mac left. A repeat of an earlier
	// request still answers, so its Macs are all checked here.
	if len(served) != 0 {
		targets = served
	}
	err = RequireInstallAuthority(ctx, tx, input.Agent, owner, session, now, input.Operation, input.Target, targets)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// recordAgentOperation links a newly created operation to the admitted agent
// use, when there is one. A replay creates nothing and records nothing.
func recordAgentOperation(ctx context.Context, tx pgx.Tx, result CreateResult) error {
	if result.Replayed {
		return nil
	}
	if err := auth.RecordAgentResource(ctx, tx, result.Request.OperationID); err != nil {
		return ErrUnavailable
	}
	return nil
}

// LockMaterializationInTx makes operation creation take turns until tx ends.
// It counts nothing: a server has no fixed number of open operations. Callers
// that must lock other shared materialization coordinates before
// MaterializeAuthorizedInTx use it first, so that every creation path keeps the
// order materialization -> policy -> targets.
func (service *Store) LockMaterializationInTx(ctx context.Context, tx pgx.Tx) error {
	if service == nil || ctx == nil || tx == nil {
		return ErrInvalid
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "account-in-flight-operations"); err != nil {
		return ErrUnavailable
	}
	return nil
}

// MaterializeAuthorizedInTx persists an operation after its caller has
// established current actor authority in tx. It deliberately accepts no
// browser-session material. Schedule and drift callers must perform their
// authority and coordinate checks in the same transaction before calling it.
func (service *Store) MaterializeAuthorizedInTx(ctx context.Context, tx pgx.Tx, now time.Time, input MaterializeInput) (CreateResult, error) {
	persist, err := service.PrepareMaterializationInTx(ctx, tx, now, input)
	if err != nil {
		return CreateResult{}, err
	}
	return persist()
}

// PrepareMaterializationInTx locks operation coordinates without writing an
// operation. The returned function must be called in the same transaction.
func (service *Store) PrepareMaterializationInTx(ctx context.Context, tx pgx.Tx, now time.Time, input MaterializeInput) (func() (CreateResult, error), error) {
	return service.prepareMaterializationInTx(ctx, tx, now, input, false)
}

func (service *Store) prepareMaterializationInTx(ctx context.Context, tx pgx.Tx, now time.Time, input MaterializeInput, direct bool) (func() (CreateResult, error), error) {
	if service == nil || service.appender == nil || ctx == nil || tx == nil || now.IsZero() || now.Unix() < 0 {
		return nil, ErrInvalid
	}
	creatorID, targetIDs, err := normalizeMaterialization(input)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
		return nil, ErrUnavailable
	}
	var fingerprint []byte
	var storedOperation uuid.UUID
	err = tx.QueryRow(ctx, `SELECT request_fingerprint, operation_id FROM operation_create_receipts WHERE idempotency_digest=$1`, input.IdempotencyDigest).Scan(&fingerprint, &storedOperation)
	if err == nil {
		if !bytes.Equal(fingerprint, input.RequestFingerprint) {
			return nil, ErrConflict
		}
		loaded, err := loadCreateResult(ctx, tx, storedOperation)
		if err != nil {
			return nil, err
		}
		loaded.Replayed = true
		return func() (CreateResult, error) { return loaded, nil }, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUnavailable
	}
	if err := service.LockMaterializationInTx(ctx, tx); err != nil {
		return nil, err
	}

	// Only a direct, single-device formula operation may proceed to the Linux checks.
	platformErr := requireNoLinuxTarget(ctx, tx, targetIDs)
	linux := errors.Is(platformErr, targetplatform.ErrLinux)
	if platformErr != nil && (!linux || !direct || len(targetIDs) != 1 ||
		!linuxFormulaOperation(commandKind(input.Operation), string(input.Target.Kind))) {
		return nil, platformErr
	}
	targetIDs, leftOut, err := service.keepServedMacs(ctx, tx, targetIDs)
	if err != nil {
		return nil, err
	}
	needsSoftware, err := InstallAddsTap(ctx, tx, input.Operation, input.Target, targetIDs)
	if err != nil {
		return nil, ErrUnavailable
	}
	coordinates, err := policyservice.LockSelectedCoordinatesMany(ctx, tx, targetIDs)
	if err != nil || len(coordinates) != len(targetIDs) {
		return nil, ErrConflict
	}
	locked, err := lockCreationTargets(ctx, tx, targetIDs)
	if err != nil {
		return nil, err
	}
	if err := bindCreationPolicies(ctx, tx, locked, coordinates); err != nil {
		return nil, err
	}
	if linux {
		target := locked[0]
		if err := requireLinuxExecutor(ctx, tx, target.endpointID, target.keyID, nil); err != nil {
			if errors.Is(err, ErrUnauthorized) {
				return nil, platformErr
			}
			return nil, err
		}
		if err := requireLinuxFormulaEvidence(ctx, tx, target.endpointID, commandKind(input.Operation), input.Target.Identity, target.policyRevision); err != nil {
			return nil, err
		}
	}
	if err := admitCreationCeilings(ctx, tx, locked, coordinates, input); err != nil {
		return nil, err
	}
	entries := make([]protocol.OperationTargetSnapshotEntryV1, 0, len(locked))
	for _, target := range locked {
		entries = append(entries, target.snapshotEntry())
	}
	return func() (CreateResult, error) {
		result, err := service.persistPreparedMaterialization(ctx, tx, input, creatorID, locked, entries, needsSoftware)
		result.LeftOut = leftOut
		return result, err
	}, nil
}

// bindCreationPolicies binds each target to the policy it follows. A target
// without one refuses them all.
func bindCreationPolicies(ctx context.Context, tx pgx.Tx, locked []creationTarget, coordinates map[uuid.UUID]policyservice.SelectedCoordinates) error {
	issued, err := policyservice.IssuedPolicies(ctx, tx, coordinates)
	if err != nil {
		return ErrConflict
	}
	for index := range locked {
		policy, found := issued[locked[index].endpointID]
		if !found || locked[index].authorityVersion <= 0 {
			return ErrConflict
		}
		locked[index].policyRevision, locked[index].policyDigest = policy.Revision, policy.Envelope
	}
	return nil
}

// snapshotEntry is what the record of an operation or command says about one
// target.
func (target creationTarget) snapshotEntry() protocol.OperationTargetSnapshotEntryV1 {
	return protocol.OperationTargetSnapshotEntryV1{
		TargetBinding: protocol.TargetBindingV1{
			EndpointID: target.endpointID.String(), DeviceKeyID: target.keyID.String(),
			DeviceKeyFingerprint: encodeDigest(target.fingerprint), AuthorityVersion: uint64(target.authorityVersion), // #nosec G115 -- checked positive when it was bound.
		},
		PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: uint64(target.policyRevision), AuthenticatedEnvelopeDigest: encodeDigest(target.policyDigest)}, // #nosec G115 -- checked positive when it was read.
	}
}

// admitCreationCeilings checks the version ceilings of each baseline that the
// targets follow.
func admitCreationCeilings(ctx context.Context, tx pgx.Tx, locked []creationTarget, coordinates map[uuid.UUID]policyservice.SelectedCoordinates, input MaterializeInput) error {
	followers := make(map[int64][]uuid.UUID)
	for _, target := range locked {
		baseline := coordinates[target.endpointID].BaselineRevision
		followers[baseline] = append(followers[baseline], target.endpointID)
	}
	for _, baseline := range slices.Sorted(maps.Keys(followers)) {
		if err := classifyCeiling(versionceiling.AdmitMany(ctx, tx, followers[baseline], baseline, input.Operation, input.Target, input.CaskUpgradePolicy)); err != nil {
			return err
		}
	}
	return nil
}

// keepServedMacs leaves out the Macs whose policy signing key was lost. It
// refuses when that leaves none.
func (service *Store) keepServedMacs(ctx context.Context, tx pgx.Tx, macs []uuid.UUID) ([]uuid.UUID, []policyservice.LeftOutMac, error) {
	kept, leftOut, err := service.LeaveOutLostKeyMacs(ctx, tx, macs)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if len(kept) == 0 {
		return nil, nil, fmt.Errorf("%w: %w", ErrConflict, policyservice.ErrPolicyKeyLost)
	}
	return kept, leftOut, nil
}

func (service *Store) persistPreparedMaterialization(ctx context.Context, tx pgx.Tx, input MaterializeInput, creatorID uuid.UUID, locked []creationTarget, entries []protocol.OperationTargetSnapshotEntryV1, needsSoftware bool) (CreateResult, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil || now.Unix() < 0 {
		return CreateResult{}, ErrUnavailable
	}
	if !input.ExpiresAt.IsZero() && !input.ExpiresAt.UTC().After(now) {
		return CreateResult{}, ErrExpired
	}
	snapshot := protocol.OperationTargetSnapshotV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Targets:         entries,
	}
	snapshotDigest, err := protocol.HashOperationV1(snapshot)
	if err != nil {
		return CreateResult{}, ErrInvalid
	}
	operationID := uuid.New()
	request := protocol.NewOperationRequestV1()
	request.OperationID = operationID.String()
	request.Operation = input.Operation
	request.Target = input.Target
	request.CaskUpgradePolicy = input.CaskUpgradePolicy
	request.TargetSnapshotDigest = protocol.EncodeOperationDigestV1(snapshotDigest)
	creatorUserID := creatorID.String()
	request.Creator = protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creatorUserID}
	request.CreatedAt = uint64(now.Unix()) // #nosec G115 -- persistenceNow is explicitly nonnegative.
	requestDigest, err := protocol.HashOperationV1(request)
	if err != nil {
		return CreateResult{}, ErrInvalid
	}
	snapshotJSON, err := json.Marshal(snapshot)
	if err != nil {
		return CreateResult{}, ErrUnavailable
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		return CreateResult{}, ErrUnavailable
	}
	expiresAt := now.Add(time.Duration(protocol.OperationTransportOperationLifetimeSeconds) * time.Second)
	if !input.ExpiresAt.IsZero() {
		candidate := input.ExpiresAt.UTC()
		if !candidate.After(now) || candidate.After(expiresAt) {
			return CreateResult{}, ErrInvalid
		}
		expiresAt = candidate
	}
	var groupDigest []byte
	if input.GroupProvenance != nil {
		groupDigest, err = decodeDigest(input.GroupProvenance.MembershipDigest)
		if err != nil {
			return CreateResult{}, ErrInvalid
		}
	}
	inserted, err := scheduledb.New(tx).InsertOperation(ctx, scheduledb.InsertOperationParams{
		ID: pgconv.UUID(operationID), CreatorUserID: pgconv.UUID(creatorID),
		CommandKind: commandKind(input.Operation), PackageKind: string(input.Target.Kind), PackageIdentity: input.Target.Identity,
		CaskUpgradePolicy: commandPolicyText(input.CaskUpgradePolicy), TargetSnapshotDigest: snapshotDigest[:],
		TargetSnapshotJson: snapshotJSON, RequestDigest: requestDigest[:], RequestJson: requestJSON,
		ProtocolVersion: int64(protocol.OperationCommandProtocolVersion), CreatedAt: pgtype.Timestamptz{Time: now, Valid: true},
		ExpiresAt: pgtype.Timestamptz{Time: expiresAt, Valid: true},
	})
	if err != nil {
		return CreateResult{}, ErrUnavailable
	}
	if inserted != 1 {
		return CreateResult{}, ErrExpired
	}
	if input.GroupProvenance != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO operation_device_group_provenance
			(operation_id,group_id,revision,name_snapshot,membership_digest,membership_count)
			VALUES ($1,$2,$3,$4,$5,$6)`, operationID, input.GroupProvenance.GroupID,
			input.GroupProvenance.Revision, input.GroupProvenance.Name, groupDigest, len(locked)); err != nil {
			return CreateResult{}, ErrUnavailable
		}
	}
	if err := insertCreationTargets(ctx, tx, operationID, locked, now, needsSoftware, auth.DeliveryUse(input.Agent)); err != nil {
		return CreateResult{}, err
	}
	entry, err := audit.NewOperationCreated(creatorID.String(), operationID.String(), now)
	if err != nil || service.appender.Append(ctx, tx, entry) != nil {
		return CreateResult{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO operation_create_receipts
		(idempotency_digest, request_fingerprint, operation_id, created_at) VALUES ($1,$2,$3,$4)`,
		input.IdempotencyDigest, input.RequestFingerprint, operationID, now); err != nil {
		return CreateResult{}, ErrUnavailable
	}
	return CreateResult{Request: request, Targets: entries, ExpiresAt: expiresAt.UTC(), Group: cloneGroupProvenance(input.GroupProvenance)}, nil
}

func insertCreationTargets(ctx context.Context, tx pgx.Tx, operationID uuid.UUID, locked []creationTarget, now time.Time, needsSoftware bool, use uuid.NullUUID) error {
	endpoints, keys := make([]uuid.UUID, len(locked)), make([]uuid.UUID, len(locked))
	fingerprints, digests := make([][]byte, len(locked)), make([][]byte, len(locked))
	versions, revisions := make([]int64, len(locked)), make([]int64, len(locked))
	for index, target := range locked {
		endpoints[index], keys[index] = target.endpointID, target.keyID
		fingerprints[index], digests[index] = target.fingerprint, target.policyDigest
		versions[index], revisions[index] = target.authorityVersion, target.policyRevision
	}
	inserted, err := tx.Exec(ctx, `INSERT INTO operation_targets (
			operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version,
			policy_effective_revision, policy_envelope_digest, state, next_eligible_at, created_at,requires_software_manage,agent_use_id
		) SELECT $1, target.endpoint_id, target.key_id, target.fingerprint, target.authority_version,
			target.policy_revision, target.policy_digest, 'queued', $8, $8,$9,$10
		FROM unnest($2::uuid[],$3::uuid[],$4::bytea[],$5::bigint[],$6::bigint[],$7::bytea[])
			AS target(endpoint_id,key_id,fingerprint,authority_version,policy_revision,policy_digest)`,
		operationID, endpoints, keys, fingerprints, versions, revisions, digests, now, needsSoftware, use)
	if err != nil || inserted.RowsAffected() != int64(len(locked)) {
		return ErrUnavailable
	}
	return nil
}

func commandPolicyText(value *protocol.HomebrewCaskUpgradePolicyV1) pgtype.Text {
	if value == nil {
		return pgtype.Text{}
	}
	return pgtype.Text{String: string(*value), Valid: true}
}

func normalizeMaterialization(input MaterializeInput) (uuid.UUID, []uuid.UUID, error) {
	creatorID, err := validateMaterializationBase(input)
	if err != nil {
		return uuid.Nil, nil, err
	}
	targetIDs, err := canonicalTargetIDs(input.TargetEndpointIDs)
	if err != nil || uint64(len(targetIDs)) > protocol.OperationCommandOperationTargets {
		return uuid.Nil, nil, ErrInvalid
	}
	if err := validateGroupProvenance(input.GroupProvenance, len(targetIDs)); err != nil {
		return uuid.Nil, nil, err
	}
	return creatorID, targetIDs, nil
}

func validateMaterializationBase(input MaterializeInput) (uuid.UUID, error) {
	if uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes ||
		uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes ||
		!validOperationTargetWithCaskUpgradePolicy(input.Operation, input.Target, input.CaskUpgradePolicy) {
		return uuid.Nil, ErrInvalid
	}
	creatorID, err := canonicalUUID(input.CreatorUserID)
	if err != nil {
		return uuid.Nil, ErrForbidden
	}
	return creatorID, nil
}

func validateGroupProvenance(value *GroupProvenance, targetCount int) error {
	if value == nil {
		return nil
	}
	if _, err := canonicalUUID(value.GroupID); err != nil || value.Revision == 0 || value.Revision > math.MaxInt64 || value.Name == "" || targetCount == 0 {
		return ErrInvalid
	}
	if _, err := decodeDigest(value.MembershipDigest); err != nil {
		return ErrInvalid
	}
	return nil
}

func cloneGroupProvenance(value *GroupProvenance) *GroupProvenance {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

type creationTarget struct {
	endpointID       uuid.UUID
	keyID            uuid.UUID
	fingerprint      []byte
	authorityVersion int64
	policyRevision   int64
	policyDigest     []byte
}

func lockCreationTargets(ctx context.Context, tx pgx.Tx, targetIDs []uuid.UUID) ([]creationTarget, error) {
	rows, err := tx.Query(ctx, `SELECT id, status, authority_version FROM managed_endpoints
		WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, targetIDs)
	if err != nil {
		return nil, ErrUnavailable
	}
	versions := make(map[uuid.UUID]int64, len(targetIDs))
	for rows.Next() {
		var id uuid.UUID
		var status string
		var version int64
		if rows.Scan(&id, &status, &version) != nil || status != "active" || version <= 0 {
			rows.Close()
			return nil, ErrConflict
		}
		versions[id] = version
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if len(versions) != len(targetIDs) {
		return nil, ErrConflict
	}
	rows, err = tx.Query(ctx, `SELECT device_id, id, key_fingerprint FROM device_keys
		WHERE device_id=ANY($1::uuid[]) AND status='active' ORDER BY device_id, id FOR UPDATE`, targetIDs)
	if err != nil {
		return nil, ErrUnavailable
	}
	keys := make(map[uuid.UUID]creationTarget, len(targetIDs))
	for rows.Next() {
		var endpointID, keyID uuid.UUID
		var fingerprint []byte
		if rows.Scan(&endpointID, &keyID, &fingerprint) != nil || len(fingerprint) == 0 {
			rows.Close()
			return nil, ErrUnavailable
		}
		if _, duplicate := keys[endpointID]; duplicate {
			rows.Close()
			return nil, ErrUnavailable
		}
		keys[endpointID] = creationTarget{endpointID: endpointID, keyID: keyID, fingerprint: append([]byte(nil), fingerprint...), authorityVersion: versions[endpointID]}
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	if len(keys) != len(targetIDs) {
		return nil, ErrConflict
	}
	result := make([]creationTarget, 0, len(targetIDs))
	for _, id := range targetIDs {
		result = append(result, keys[id])
	}
	return result, nil
}

// StoredTargetSnapshot reads back the record that this server wrote with an
// operation, and holds it to the digest written beside it. It is never sent, so
// the size of one message does not bound it: the record of the most targets an
// operation may have is larger than that.
func StoredTargetSnapshot(raw, digest []byte) (protocol.OperationTargetSnapshotV1, error) {
	var snapshot protocol.OperationTargetSnapshotV1
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return protocol.OperationTargetSnapshotV1{}, err
	}
	computed, err := protocol.HashOperationV1(snapshot)
	if err != nil {
		return protocol.OperationTargetSnapshotV1{}, err
	}
	if !bytes.Equal(computed[:], digest) {
		return protocol.OperationTargetSnapshotV1{}, errors.New("stored targets do not match their digest")
	}
	return snapshot, nil
}

func loadCreateResult(ctx context.Context, tx pgx.Tx, operationID uuid.UUID) (CreateResult, error) {
	var requestJSON, snapshotJSON, snapshotDigest []byte
	var expires time.Time
	var remaining []string
	if err := tx.QueryRow(ctx, `SELECT request_json, target_snapshot_json, target_snapshot_digest, expires_at,
		ARRAY(SELECT endpoint_id::text FROM operation_targets WHERE operation_id=$1)
		FROM operations WHERE id=$1`, operationID).Scan(&requestJSON, &snapshotJSON, &snapshotDigest, &expires, &remaining); err != nil {
		return CreateResult{}, ErrUnavailable
	}
	request, err := protocol.DecodeOperationRequestV1(requestJSON)
	if err != nil {
		return CreateResult{}, ErrUnavailable
	}
	snapshot, err := StoredTargetSnapshot(snapshotJSON, snapshotDigest)
	if err != nil || len(remaining) == 0 {
		return CreateResult{}, ErrUnavailable
	}
	// Read membership and the digest-bound snapshot in one statement. Use
	// the original bindings only for saved targets: retirement keeps their
	// rows, whereas erasure removes them without changing the request.
	present := make(map[string]bool, len(remaining))
	for _, id := range remaining {
		present[id] = true
	}
	targets := make([]protocol.OperationTargetSnapshotEntryV1, 0, len(remaining))
	for _, entry := range snapshot.Targets {
		if present[entry.TargetBinding.EndpointID] {
			targets = append(targets, entry)
		}
	}
	if len(targets) != len(remaining) {
		return CreateResult{}, ErrUnavailable
	}
	result := CreateResult{Request: request, Targets: targets, ExpiresAt: expires.UTC()}
	var groupID uuid.UUID
	var revision int64
	var name string
	var digest []byte
	err = tx.QueryRow(ctx, `SELECT group_id,revision,name_snapshot,membership_digest
		FROM operation_device_group_provenance WHERE operation_id=$1`, operationID).Scan(&groupID, &revision, &name, &digest)
	if err == nil {
		if revision <= 0 || len(digest) != sha256.Size {
			return CreateResult{}, ErrUnavailable
		}
		result.Group = &GroupProvenance{GroupID: groupID.String(), Revision: uint64(revision), Name: name, MembershipDigest: encodeDigest(digest)}
		if result.Group.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, result.Group.GroupID, result.Group.Revision); err != nil {
			return CreateResult{}, ErrUnavailable
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return CreateResult{}, ErrUnavailable
	}
	return result, nil
}

func canonicalTargetIDs(values []string) ([]uuid.UUID, error) {
	if len(values) == 0 {
		return nil, ErrInvalid
	}
	result := make([]uuid.UUID, 0, len(values))
	seen := make(map[uuid.UUID]struct{}, len(values))
	for _, value := range values {
		parsed, err := canonicalUUID(value)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[parsed]; duplicate {
			return nil, ErrInvalid
		}
		seen[parsed] = struct{}{}
		result = append(result, parsed)
	}
	sort.Slice(result, func(i, j int) bool { return bytes.Compare(result[i][:], result[j][:]) < 0 })
	return result, nil
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, fmt.Errorf("invalid canonical UUID"))
}

func validOperationTarget(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1) bool {
	return validOperationTargetWithCaskUpgradePolicy(operation, target, nil)
}

func validOperationTargetWithCaskUpgradePolicy(operation protocol.HomebrewPolicyOperationV1, target protocol.HomebrewPackageReferenceV1, caskUpgradePolicy *protocol.HomebrewCaskUpgradePolicyV1) bool {
	request := protocol.NewOperationRequestV1()
	request.OperationID = uuid.NewString()
	request.Operation = operation
	request.Target = target
	request.CaskUpgradePolicy = caskUpgradePolicy
	request.TargetSnapshotDigest = encodeDigest(make([]byte, protocol.OperationCommandDigestBytes))
	creatorUserID := uuid.NewString()
	request.Creator = protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creatorUserID}
	request.CreatedAt = 0
	_, err := protocol.BuildOperationBytesV1(request)
	return err == nil
}

func commandKind(value protocol.HomebrewPolicyOperationV1) string { return "homebrew-" + string(value) }
func encodeDigest(value []byte) string                            { return base64.RawURLEncoding.EncodeToString(value) }
func decodeDigest(value string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || uint64(len(decoded)) != protocol.OperationCommandDigestBytes || encodeDigest(decoded) != value {
		return nil, ErrInvalid
	}
	return decoded, nil
}
