package tap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type Store struct {
	pool           *pgxpool.Pool
	audit          AuditRecorder
	maximumTargets uint64
}

func NewStore(pool *pgxpool.Pool, audit AuditRecorder, maximumTargets uint64) *Store {
	return &Store{pool: pool, audit: audit, maximumTargets: maximumTargets}
}

func (store *Store) Create(ctx context.Context, input CreateInput) (Operation, error) {
	return store.create(ctx, input, nil)
}

// CreateResolved is the immutable group-targeted path. Current
// operations.create authority, group resolution, endpoint/key/policy locking,
// and persistence share one transaction.
func (store *Store) CreateResolved(ctx context.Context, input CreateInput, resolver TargetSelectionResolver) (Operation, error) {
	if resolver == nil {
		return Operation{}, ErrInvalid
	}
	return store.create(ctx, input, resolver)
}

func (store *Store) create(ctx context.Context, input CreateInput, resolver TargetSelectionResolver) (Operation, error) {
	if store == nil || store.pool == nil || store.audit == nil || store.maximumTargets == 0 || store.maximumTargets >= uint64(math.MaxInt64) || ctx == nil || len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size || !validTapName(input.TapName) {
		return Operation{}, ErrInvalid
	}
	remote, ok := canonicalPublicGitRemote(input.GitRemoteURL)
	if !ok {
		return Operation{}, ErrInvalid
	}
	ownerID, err := canonicalUUID(input.OwnerUserID)
	if err != nil {
		return Operation{}, ErrForbidden
	}
	sessionID, err := command.SessionOrAgentID(input.Agent, input.SessionID)
	if err != nil {
		return Operation{}, ErrForbidden
	}
	if resolver == nil {
		if uint64(len(input.TargetEndpointIDs)) > store.maximumTargets {
			return Operation{}, ErrInvalid
		}
		if _, err := canonicalTargetIDs(input.TargetEndpointIDs); err != nil {
			return Operation{}, ErrInvalid
		}
	} else if len(input.TargetEndpointIDs) != 0 {
		return Operation{}, ErrInvalid
	}

	var result Operation
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := command.RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCreate); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		var storedFingerprint []byte
		var storedOperationID uuid.UUID
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,operation_id FROM tap_operation_create_receipts WHERE idempotency_digest=$1`, input.IdempotencyDigest).Scan(&storedFingerprint, &storedOperationID)
		if err == nil {
			if !bytes.Equal(storedFingerprint, input.RequestFingerprint) {
				return ErrConflict
			}
			loaded, err := loadOperation(ctx, tx, storedOperationID)
			if err != nil {
				return err
			}
			loaded.Replayed = true
			result = loaded
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}

		endpointStrings := input.TargetEndpointIDs
		var group *GroupProvenance
		if resolver != nil {
			endpointStrings, group, err = resolver(ctx, tx)
			if err != nil {
				return err
			}
			// A group's Linux members are left out; the rest carry on.
			if endpointStrings, err = targetplatform.DropLinux(ctx, tx, endpointStrings); errors.Is(err, targetplatform.ErrLinux) {
				return fmt.Errorf("%w: %w", ErrConflict, err)
			} else if err != nil {
				return ErrUnavailable
			}
		}
		if uint64(len(endpointStrings)) > store.maximumTargets {
			return ErrInvalid
		}
		endpointIDs, err := canonicalTargetIDs(endpointStrings)
		if err != nil || validateGroupProvenance(group, len(endpointIDs)) != nil {
			return ErrInvalid
		}
		if err := targetplatform.RequireNoLinux(ctx, tx, endpointIDs); errors.Is(err, targetplatform.ErrLinux) {
			return fmt.Errorf("%w: %w", ErrConflict, err)
		} else if err != nil {
			return ErrUnavailable
		}
		// The server does not mount tap creation. A caller that mounts it must pass
		// the wrapping key here, so that a key that still opens is not taken for a
		// lost one.
		endpointIDs, leftOut, err := policyservice.LeaveOutLostKeyMacs(ctx, tx, nil, endpointIDs)
		if err != nil {
			return ErrUnavailable
		}
		if len(endpointIDs) == 0 {
			return fmt.Errorf("%w: %w", ErrConflict, policyservice.ErrPolicyKeyLost)
		}
		// This can lock the policy, which goes before the targets.
		needsSoftware, err := command.RequireTapAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, input.TapName, remote, endpointIDs)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		locked, entries, err := lockTargetSnapshot(ctx, tx, endpointIDs)
		if err != nil {
			return err
		}
		snapshot := protocol.OperationTargetSnapshotV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Targets:         entries,
		}
		snapshotDigest, err := protocol.HashOperationV1(snapshot)
		if err != nil {
			return ErrInvalid
		}
		snapshotJSON, err := json.Marshal(snapshot)
		if err != nil {
			return ErrUnavailable
		}
		operationID := uuid.New()
		creator := ownerID.String()
		request := protocol.TapOperationRequestV1{
			OperationBaseV1:      protocol.OperationBaseV1{SchemaID: protocol.TapOperationRequestV1SchemaID, ProtocolVersion: protocol.TapOperationV1ProtocolVersion},
			OperationID:          operationID.String(),
			Tap:                  protocol.TapOperationV1{Name: input.TapName, GitRemoteURL: remote, ConnectionTrust: protocol.TapConnectionTrustV1SystemPKISameOrigin, CredentialHandoff: protocol.TapCredentialHandoffV1None},
			TargetSnapshotDigest: encodeDigest(snapshotDigest[:]),
			Creator:              protocol.OperationRequestCreatorV1{Kind: "console-user", UserID: &creator},
			CreatedAt:            uint64(now.Unix()), // #nosec G115 -- checked non-negative above.
		}
		requestDigest, err := protocol.HashTapOperationV1(request)
		if err != nil {
			return ErrUnavailable
		}
		requestJSON, err := json.Marshal(request)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.DecodeTapOperationRequestV1(requestJSON); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tap_operations(id,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_digest,target_snapshot_json,request_digest,request_json,created_by_user_id,created_at,requires_software_manage,agent_use_id)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, operationID, input.TapName, remote, ConnectionTrust, CredentialHandoff, snapshotDigest[:], snapshotJSON, requestDigest[:], requestJSON, ownerID, now, needsSoftware, auth.DeliveryUse(input.Agent)); err != nil {
			return ErrUnavailable
		}
		if err := insertTargets(ctx, tx, operationID, locked, now); err != nil {
			return err
		}
		if group != nil {
			digest, err := decodeDigest(group.MembershipDigest)
			if err != nil {
				return ErrInvalid
			}
			if _, err := tx.Exec(ctx, `INSERT INTO tap_operation_group_provenance(operation_id,group_id,revision,name_snapshot,membership_digest,membership_count)
				VALUES($1,$2,$3,$4,$5,$6)`, operationID, group.GroupID, group.Revision, group.Name, digest, len(endpointIDs)); err != nil {
				return ErrUnavailable
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tap_operation_create_receipts(idempotency_digest,request_fingerprint,operation_id,created_at) VALUES($1,$2,$3,$4)`, input.IdempotencyDigest, input.RequestFingerprint, operationID, now); err != nil {
			return ErrUnavailable
		}
		if err := store.audit.RecordCreated(ctx, tx, ownerID.String(), operationID.String(), now); err != nil {
			return ErrUnavailable
		}
		if err := auth.RecordAgentResource(ctx, tx, operationID.String()); err != nil {
			return ErrUnavailable
		}
		result = Operation{ID: operationID.String(), TapName: input.TapName, GitRemoteURL: remote, ConnectionTrust: ConnectionTrust, CredentialHandoff: CredentialHandoff, Targets: entries, Group: cloneGroup(group), CreatedAt: now.UTC(), LeftOut: leftOut}
		if result.Group != nil {
			// A replay reads the same list from the revision's membership.
			if result.Group.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, result.Group.GroupID, result.Group.Revision); err != nil {
				return ErrUnavailable
			}
		}
		return nil
	})
	if err != nil {
		return Operation{}, err
	}
	return result, nil
}

type lockedTarget struct {
	endpointID, keyID uuid.UUID
	fingerprint       []byte
	authorityVersion  int64
	policyRevision    int64
	policyDigest      []byte
}

func lockTargetSnapshot(ctx context.Context, tx pgx.Tx, targetIDs []uuid.UUID) ([]lockedTarget, []protocol.OperationTargetSnapshotEntryV1, error) {
	coordinates, err := policyservice.LockSelectedCoordinatesMany(ctx, tx, targetIDs)
	if err != nil || len(coordinates) != len(targetIDs) {
		return nil, nil, ErrConflict
	}
	rows, err := tx.Query(ctx, `SELECT id,status,authority_version FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, targetIDs)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	versions := make(map[uuid.UUID]int64, len(targetIDs))
	for rows.Next() {
		var id uuid.UUID
		var status string
		var version int64
		if rows.Scan(&id, &status, &version) != nil || status != "active" || version <= 0 {
			rows.Close()
			return nil, nil, ErrConflict
		}
		versions[id] = version
	}
	rows.Close()
	if rows.Err() != nil {
		return nil, nil, ErrUnavailable
	}
	if len(versions) != len(targetIDs) {
		return nil, nil, ErrConflict
	}
	rows, err = tx.Query(ctx, `SELECT device_id,id,key_fingerprint FROM device_keys WHERE device_id=ANY($1::uuid[]) AND status='active' ORDER BY device_id,id FOR UPDATE`, targetIDs)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	byEndpoint := make(map[uuid.UUID]lockedTarget, len(targetIDs))
	for rows.Next() {
		var endpointID, keyID uuid.UUID
		var fingerprint []byte
		if rows.Scan(&endpointID, &keyID, &fingerprint) != nil || len(fingerprint) == 0 {
			rows.Close()
			return nil, nil, ErrUnavailable
		}
		if _, duplicate := byEndpoint[endpointID]; duplicate {
			rows.Close()
			return nil, nil, ErrUnavailable
		}
		byEndpoint[endpointID] = lockedTarget{endpointID: endpointID, keyID: keyID, fingerprint: append([]byte(nil), fingerprint...), authorityVersion: versions[endpointID]}
	}
	rows.Close()
	if rows.Err() != nil || len(byEndpoint) != len(targetIDs) {
		return nil, nil, ErrConflict
	}
	issued, err := policyservice.IssuedPolicies(ctx, tx, coordinates)
	if err != nil {
		return nil, nil, ErrConflict
	}
	locked := make([]lockedTarget, 0, len(targetIDs))
	entries := make([]protocol.OperationTargetSnapshotEntryV1, 0, len(targetIDs))
	for _, targetID := range targetIDs {
		target, policy := byEndpoint[targetID], issued[targetID]
		target.policyRevision, target.policyDigest = policy.Revision, policy.Envelope
		if target.policyRevision <= 0 || len(target.policyDigest) != sha256.Size {
			return nil, nil, ErrConflict
		}
		locked = append(locked, target)
		entries = append(entries, protocol.OperationTargetSnapshotEntryV1{
			TargetBinding:  protocol.TargetBindingV1{EndpointID: target.endpointID.String(), DeviceKeyID: target.keyID.String(), DeviceKeyFingerprint: encodeDigest(target.fingerprint), AuthorityVersion: uint64(target.authorityVersion)}, // #nosec G115 -- checked positive above.
			PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: uint64(target.policyRevision), AuthenticatedEnvelopeDigest: encodeDigest(target.policyDigest)},                                                                     // #nosec G115 -- checked positive above.
		})
	}
	return locked, entries, nil
}

func insertTargets(ctx context.Context, tx pgx.Tx, operationID uuid.UUID, locked []lockedTarget, now time.Time) error {
	endpoints, keys := make([]uuid.UUID, len(locked)), make([]uuid.UUID, len(locked))
	fingerprints, digests := make([][]byte, len(locked)), make([][]byte, len(locked))
	versions, revisions := make([]int64, len(locked)), make([]int64, len(locked))
	for index, target := range locked {
		endpoints[index], keys[index] = target.endpointID, target.keyID
		fingerprints[index], digests[index] = target.fingerprint, target.policyDigest
		versions[index], revisions[index] = target.authorityVersion, target.policyRevision
	}
	inserted, err := tx.Exec(ctx, `INSERT INTO tap_operation_targets(operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,created_at)
		SELECT $1,target.endpoint_id,target.key_id,target.fingerprint,target.authority_version,target.policy_revision,target.policy_digest,'queued',$8
		FROM unnest($2::uuid[],$3::uuid[],$4::bytea[],$5::bigint[],$6::bigint[],$7::bytea[])
			AS target(endpoint_id,key_id,fingerprint,authority_version,policy_revision,policy_digest)`,
		operationID, endpoints, keys, fingerprints, versions, revisions, digests, now)
	if err != nil || inserted.RowsAffected() != int64(len(locked)) {
		return ErrUnavailable
	}
	return nil
}

func loadOperation(ctx context.Context, tx pgx.Tx, operationID uuid.UUID) (Operation, error) {
	var result Operation
	var snapshotJSON, snapshotDigest []byte
	var remaining []string
	if err := tx.QueryRow(ctx, `SELECT id::text,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_json,target_snapshot_digest,created_at,
		ARRAY(SELECT endpoint_id::text FROM tap_operation_targets WHERE operation_id=$1)
		FROM tap_operations WHERE id=$1`, operationID).Scan(&result.ID, &result.TapName, &result.GitRemoteURL, &result.ConnectionTrust, &result.CredentialHandoff, &snapshotJSON, &snapshotDigest, &result.CreatedAt, &remaining); err != nil {
		return Operation{}, ErrUnavailable
	}
	snapshot, err := command.StoredTargetSnapshot(snapshotJSON, snapshotDigest)
	if err != nil || len(remaining) == 0 {
		return Operation{}, ErrUnavailable
	}
	// The request still binds the original snapshot. Replay only the members
	// that have a saved target row, in the original order. Retirement alone
	// keeps the target row; erasure removes it.
	present := make(map[string]bool, len(remaining))
	for _, id := range remaining {
		present[id] = true
	}
	result.Targets = make([]protocol.OperationTargetSnapshotEntryV1, 0, len(remaining))
	for _, entry := range snapshot.Targets {
		if present[entry.TargetBinding.EndpointID] {
			result.Targets = append(result.Targets, entry)
		}
	}
	if len(result.Targets) != len(remaining) {
		return Operation{}, ErrUnavailable
	}
	var groupID uuid.UUID
	var revision int64
	var name string
	var digest []byte
	err = tx.QueryRow(ctx, `SELECT group_id,revision,name_snapshot,membership_digest FROM tap_operation_group_provenance WHERE operation_id=$1`, operationID).Scan(&groupID, &revision, &name, &digest)
	if err == nil {
		if revision <= 0 || len(digest) != sha256.Size {
			return Operation{}, ErrUnavailable
		}
		result.Group = &GroupProvenance{GroupID: groupID.String(), Revision: uint64(revision), Name: name, MembershipDigest: encodeDigest(digest)} // #nosec G115 -- checked positive above.
		if result.Group.Skipped, err = targetplatform.SkippedInGroup(ctx, tx, result.Group.GroupID, result.Group.Revision); err != nil {
			return Operation{}, ErrUnavailable
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return Operation{}, ErrUnavailable
	}
	result.CreatedAt = result.CreatedAt.UTC()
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
			return nil, ErrInvalid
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

func validateGroupProvenance(value *GroupProvenance, targetCount int) error {
	if value == nil {
		return nil
	}
	if targetCount == 0 || value.Revision == 0 || value.Name == "" {
		return ErrInvalid
	}
	if _, err := canonicalUUID(value.GroupID); err != nil {
		return ErrInvalid
	}
	digest, err := base64.RawURLEncoding.DecodeString(value.MembershipDigest)
	if err != nil || len(digest) != sha256.Size || encodeDigest(digest) != value.MembershipDigest {
		return ErrInvalid
	}
	return nil
}

func cloneGroup(value *GroupProvenance) *GroupProvenance {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func canonicalUUID(value string) (uuid.UUID, error) {
	return canonicalid.ParseOr(value, fmt.Errorf("invalid canonical UUID"))
}
