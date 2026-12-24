package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceliveness"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrPolicyDenied  = errors.New("operation package is not permitted by active policy")
	ErrQuotaExceeded = errors.New("operation quota is exhausted")
)

// DeviceSelfServiceCreateInput cannot carry a device identifier, platform
// user, role, or caller-selected operation. CreateDeviceSelfService resolves
// the device from SessionTokenDigest and always creates one formula install
// targeted back to that device.
type DeviceSelfServiceCreateInput struct {
	SessionTokenDigest      endpoint.SessionTokenDigest
	Target                  protocol.HomebrewPackageReferenceV1
	RequesterLocalUID       uint64
	RequesterAuditSessionID int64
	IdempotencyDigest       endpoint.IdempotencyDigest
	RequestFingerprint      endpoint.RequestFingerprint
}

type DeviceSelfServiceCreateResult struct {
	OperationID string
	Replayed    bool
}

// CreateDeviceSelfService is the only device catalogue path into the command
// pipeline. Authority, current policy, the per-device quota, immutable target
// binding, receipt, audit and outbox persistence share one transaction.
func (service *Store) CreateDeviceSelfService(ctx context.Context, input DeviceSelfServiceCreateInput) (DeviceSelfServiceCreateResult, error) {
	requesterLocalUID, requesterLocalUIDOK := deviceSelfServiceInt64(input.RequesterLocalUID)
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil ||
		len(input.SessionTokenDigest) != sha256.Size || len(input.IdempotencyDigest) != sha256.Size || len(input.RequestFingerprint) != sha256.Size ||
		input.Target.Kind != protocol.HomebrewPackageKindV1Formula || !validOperationTarget(protocol.HomebrewPolicyOperationV1Install, input.Target) ||
		!requesterLocalUIDOK ||
		input.RequesterLocalUID < catalogueprotocol.CatalogueV1LocalUserUIDMinimum || input.RequesterLocalUID > catalogueprotocol.CatalogueV1LocalUserUIDMaximum ||
		input.RequesterAuditSessionID < int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMinimum) || input.RequesterAuditSessionID > int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMaximum) {
		return DeviceSelfServiceCreateResult{}, ErrInvalid
	}

	var result DeviceSelfServiceCreateResult
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		createdAt, createdAtOK := deviceSelfServiceUint64(now.Unix())
		if err != nil || !createdAtOK {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}

		var fingerprint []byte
		var storedOperation uuid.UUID
		err = tx.QueryRow(ctx, `SELECT request_fingerprint, operation_id FROM operation_create_receipts WHERE idempotency_digest=$1`, input.IdempotencyDigest).Scan(&fingerprint, &storedOperation)
		if err == nil {
			if !bytes.Equal(fingerprint, input.RequestFingerprint) {
				return ErrConflict
			}
			session, err := resolveDeviceSelfServiceSession(ctx, tx, input.SessionTokenDigest)
			if err != nil {
				return err
			}
			if err := validateDeviceSelfServiceReplay(ctx, tx, storedOperation, session.DeviceID, requesterLocalUID, input); err != nil {
				return err
			}
			loaded, err := loadCreateResult(ctx, tx, storedOperation)
			if err != nil {
				return err
			}
			if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, session.DeviceID); err != nil {
				return ErrUnavailable
			}
			result = DeviceSelfServiceCreateResult{OperationID: loaded.Request.OperationID, Replayed: true}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}

		candidateDeviceID, err := resolveDeviceSelfServiceCandidate(ctx, tx, input.SessionTokenDigest)
		if err != nil {
			return err
		}
		// This lock comes before the policy and endpoint row locks, as in normal
		// operation creation.
		if err := service.LockMaterializationInTx(ctx, tx); err != nil {
			return err
		}
		if err := lockDeviceSelfServiceQuota(ctx, tx, candidateDeviceID); err != nil {
			return err
		}
		baselineRevision, signingEpoch, err := lockDeviceSelfServicePolicyState(ctx, tx, candidateDeviceID)
		if err != nil {
			return err
		}
		session, err := resolveDeviceSelfServiceSession(ctx, tx, input.SessionTokenDigest)
		if err != nil || session.DeviceID != candidateDeviceID.String() {
			return ErrUnauthorized
		}
		if err := requireNoLinuxTarget(ctx, tx, []uuid.UUID{candidateDeviceID}); err != nil {
			return err
		}
		if err := admitDeviceSelfServiceQuota(ctx, tx, candidateDeviceID); err != nil {
			return err
		}

		locked, err := lockCreationTargets(ctx, tx, []uuid.UUID{candidateDeviceID})
		if err != nil {
			return err
		}
		if len(locked) != 1 || locked[0].keyID.String() != session.KeyID {
			return ErrUnauthorized
		}
		if err := bindDeviceSelfServicePolicy(ctx, tx, &locked[0], baselineRevision, signingEpoch, input.Target.Identity); err != nil {
			return err
		}
		if err := admitVersionCeilings(ctx, tx, candidateDeviceID, baselineRevision, protocol.HomebrewPolicyOperationV1Install, input.Target, nil); errors.Is(err, ErrVersionCeiling) {
			return ErrPolicyDenied
		} else if err != nil {
			return err
		}
		authorityVersion, authorityVersionOK := deviceSelfServiceUint64(locked[0].authorityVersion)
		policyRevision, policyRevisionOK := deviceSelfServiceUint64(locked[0].policyRevision)
		if !authorityVersionOK || !policyRevisionOK {
			return ErrUnavailable
		}

		entry := protocol.OperationTargetSnapshotEntryV1{
			TargetBinding: protocol.TargetBindingV1{
				EndpointID: locked[0].endpointID.String(), DeviceKeyID: locked[0].keyID.String(),
				DeviceKeyFingerprint: encodeDigest(locked[0].fingerprint), AuthorityVersion: authorityVersion,
			},
			PolicyIdentity: protocol.PolicyIdentityV1{EffectiveRevision: policyRevision, AuthenticatedEnvelopeDigest: encodeDigest(locked[0].policyDigest)},
		}
		snapshot := protocol.OperationTargetSnapshotV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationTargetSnapshotV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			Targets:         []protocol.OperationTargetSnapshotEntryV1{entry},
		}
		snapshotDigest, err := protocol.HashOperationV1(snapshot)
		if err != nil {
			return ErrInvalid
		}
		operationID := uuid.New()
		request := protocol.NewOperationRequestV1()
		request.OperationID = operationID.String()
		request.Operation = protocol.HomebrewPolicyOperationV1Install
		request.Target = input.Target
		request.TargetSnapshotDigest = protocol.EncodeOperationDigestV1(snapshotDigest)
		creatorDeviceID := candidateDeviceID.String()
		request.Creator = protocol.OperationRequestCreatorV1{
			Kind:     "device-self-service",
			DeviceID: &creatorDeviceID,
			LocalUser: &protocol.OperationLocalMacOSUserV1{
				Kind: "local-macos-user", UID: input.RequesterLocalUID, AuditSessionID: input.RequesterAuditSessionID,
			},
		}
		request.CreatedAt = createdAt
		requestDigest, err := protocol.HashOperationV1(request)
		if err != nil {
			return ErrInvalid
		}
		snapshotJSON, err := json.Marshal(snapshot)
		if err != nil {
			return ErrUnavailable
		}
		requestJSON, err := json.Marshal(request)
		if err != nil {
			return ErrUnavailable
		}
		expiresAt := now.Add(time.Duration(protocol.OperationTransportOperationLifetimeSeconds) * time.Second)
		if _, err := tx.Exec(ctx, `INSERT INTO operations (
			id, creator_kind, creator_device_id, requester_local_uid, requester_audit_session_id,
			command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json,
			request_digest, request_json, protocol_version, created_at, expires_at
		) VALUES ($1,'device-self-service',$2,$3,$4,'homebrew-install','formula',$5,$6,$7,$8,$9,$10,$11,$12)`,
			operationID, candidateDeviceID, requesterLocalUID, input.RequesterAuditSessionID, input.Target.Identity,
			snapshotDigest[:], snapshotJSON, requestDigest[:], requestJSON, protocol.OperationCommandProtocolVersion, now, expiresAt); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_targets (
			operation_id, endpoint_id, active_key_id, active_key_fingerprint, authority_version,
			policy_effective_revision, policy_envelope_digest, state, next_eligible_at, created_at
		) VALUES ($1,$2,$3,$4,$5,$6,$7,'queued',$8,$8)`, operationID, locked[0].endpointID, locked[0].keyID,
			locked[0].fingerprint, locked[0].authorityVersion, locked[0].policyRevision, locked[0].policyDigest, now); err != nil {
			return ErrUnavailable
		}
		auditEntry, err := audit.NewDeviceSelfServiceOperationCreated(candidateDeviceID.String(), operationID.String(), now)
		if err != nil || service.appender.Append(ctx, tx, auditEntry) != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_create_receipts
			(idempotency_digest, request_fingerprint, operation_id, created_at) VALUES ($1,$2,$3,$4)`,
			input.IdempotencyDigest, input.RequestFingerprint, operationID, now); err != nil {
			return ErrUnavailable
		}
		if _, err := deviceliveness.RecordAuthoritativeActivity(ctx, tx, candidateDeviceID.String()); err != nil {
			return ErrUnavailable
		}
		result = DeviceSelfServiceCreateResult{OperationID: operationID.String()}
		return nil
	})
	if err != nil {
		return DeviceSelfServiceCreateResult{}, err
	}
	return result, nil
}

func resolveDeviceSelfServiceCandidate(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest) (uuid.UUID, error) {
	var deviceID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT session.device_id
		FROM device_sessions AS session
		JOIN managed_endpoints AS device ON device.id=session.device_id
		JOIN device_keys AS key ON key.id=session.key_id AND key.device_id=session.device_id
		WHERE session.token_digest=$1 AND session.status='active' AND device.status='active' AND key.status='active'
		  AND session.idle_expires_at > clock_timestamp() AND session.absolute_expires_at > clock_timestamp()`, token).Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, ErrUnauthorized
	}
	if err != nil || deviceID == uuid.Nil {
		return uuid.Nil, ErrUnavailable
	}
	return deviceID, nil
}

type deviceSelfServiceSession struct {
	DeviceID string
	KeyID    string
}

func resolveDeviceSelfServiceSession(ctx context.Context, tx pgx.Tx, token endpoint.SessionTokenDigest) (deviceSelfServiceSession, error) {
	locked, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
	if errors.Is(err, deviceauthority.ErrUnauthorized) {
		return deviceSelfServiceSession{}, ErrUnauthorized
	}
	if err != nil {
		return deviceSelfServiceSession{}, ErrUnavailable
	}
	sessionID, sessionErr := canonicalid.Read(locked.ID)
	deviceID, deviceErr := canonicalid.Read(locked.DeviceID)
	if sessionErr != nil || deviceErr != nil {
		return deviceSelfServiceSession{}, ErrUnavailable
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return deviceSelfServiceSession{}, ErrUnavailable
	}
	var lastSeenAt time.Time
	if err := tx.QueryRow(ctx, `SELECT last_seen_at FROM device_sessions WHERE id=$1`, sessionID).Scan(&lastSeenAt); err != nil {
		return deviceSelfServiceSession{}, ErrUnavailable
	}
	absoluteExpiresAt := locked.AbsoluteExpiry
	touchCadence := time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleTouchIntervalSeconds) * time.Second
	if !lastSeenAt.Add(touchCadence).After(now) {
		idleExpiresAt := now.Add(time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second)
		if idleExpiresAt.After(absoluteExpiresAt) {
			idleExpiresAt = absoluteExpiresAt
		}
		command, err := tx.Exec(ctx, `UPDATE device_sessions SET last_seen_at=$2,idle_expires_at=$3 WHERE id=$1 AND status='active'`, sessionID, now, idleExpiresAt)
		if err != nil || command.RowsAffected() != 1 {
			return deviceSelfServiceSession{}, ErrUnavailable
		}
	}
	return deviceSelfServiceSession{DeviceID: deviceID.String(), KeyID: locked.KeyID}, nil
}

func lockDeviceSelfServiceQuota(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.device-self-service-operation.v1:' || $1::text,0))`, deviceID); err != nil {
		return ErrUnavailable
	}
	return nil
}

func admitDeviceSelfServiceQuota(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	var count int64
	err := tx.QueryRow(ctx, `SELECT count(*)
		FROM operations AS operation
		JOIN operation_targets AS target ON target.operation_id=operation.id
		WHERE operation.creator_kind='device-self-service'
		  AND operation.creator_device_id=$1
		  AND target.endpoint_id=$1
		  AND target.state IN ('queued','offered','acknowledged','running')`, deviceID).Scan(&count)
	if err != nil || count < 0 {
		return ErrUnavailable
	}
	if uint64(count) >= catalogueprotocol.CatalogueV1InFlightSelfInstallMaximumPerDevice {
		return ErrQuotaExceeded
	}
	return nil
}

func lockDeviceSelfServicePolicyState(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (int64, int64, error) {
	selected, err := policyservice.LockSelectedCoordinates(ctx, tx, deviceID)
	if err != nil || selected.BaselineRevision <= 0 || selected.SigningEpoch <= 0 {
		return 0, 0, ErrPolicyDenied
	}
	return selected.BaselineRevision, selected.SigningEpoch, nil
}

func bindDeviceSelfServicePolicy(ctx context.Context, tx pgx.Tx, target *creationTarget, baselineRevision, signingEpoch int64, identity string) error {
	if target == nil || target.endpointID == uuid.Nil || baselineRevision <= 0 || signingEpoch <= 0 {
		return ErrUnavailable
	}
	var canonical, expectedDigest []byte
	err := tx.QueryRow(ctx, `SELECT canonical_payload, canonical_payload_digest
		FROM policy_baselines WHERE revision=$1`, baselineRevision).Scan(&canonical, &expectedDigest)
	if err != nil || len(canonical) == 0 || len(expectedDigest) != sha256.Size {
		return ErrUnavailable
	}
	var policy protocol.EffectivePolicyPayloadV2
	if json.Unmarshal(canonical, &policy) != nil {
		return ErrUnavailable
	}
	rebuilt, err := protocol.CanonicalizeEffectivePolicyPayloadV2(policy)
	digest := sha256.Sum256(rebuilt)
	if err != nil || !bytes.Equal(canonical, rebuilt) || !bytes.Equal(expectedDigest, digest[:]) {
		return ErrUnavailable
	}
	policy, _ = policyname.Stored(policy)
	if !deviceSelfServicePolicyPermitsFormula(policy, policyname.Package(identity)) {
		return ErrPolicyDenied
	}
	err = tx.QueryRow(ctx, `SELECT effective_revision, authenticated_envelope_digest
		FROM policy_effective_bundles
		WHERE device_id=$1 AND baseline_revision=$2 AND signing_epoch=$3
		ORDER BY effective_revision DESC LIMIT 1`, target.endpointID, baselineRevision, signingEpoch).Scan(&target.policyRevision, &target.policyDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrPolicyDenied
	}
	if err != nil || target.policyRevision <= 0 || len(target.policyDigest) == 0 {
		return ErrUnavailable
	}
	return nil
}

func deviceSelfServicePolicyPermitsFormula(policy protocol.EffectivePolicyPayloadV2, identity string) bool {
	if sortedContains(policy.Formulae.Prohibited, identity) {
		return false
	}
	return policy.Formulae.Admission == protocol.EffectivePolicyAdmissionV2Open || sortedContains(policy.Formulae.Allowed, identity)
}

func sortedContains(values []string, wanted string) bool {
	index := sort.SearchStrings(values, wanted)
	return index < len(values) && values[index] == wanted
}

func validateDeviceSelfServiceReplay(ctx context.Context, tx pgx.Tx, operationID uuid.UUID, deviceID string, requesterLocalUID int64, input DeviceSelfServiceCreateInput) error {
	var creatorKind, creatorDeviceID, commandKind, packageKind, packageIdentity string
	var localUID, auditSessionID int64
	err := tx.QueryRow(ctx, `SELECT creator_kind, creator_device_id::text, requester_local_uid,
		requester_audit_session_id, command_kind, package_kind, package_identity
		FROM operations WHERE id=$1`, operationID).Scan(
		&creatorKind, &creatorDeviceID, &localUID, &auditSessionID, &commandKind, &packageKind, &packageIdentity,
	)
	if err != nil {
		return ErrUnavailable
	}
	if creatorKind != "device-self-service" || creatorDeviceID != deviceID || localUID != requesterLocalUID || auditSessionID != input.RequesterAuditSessionID ||
		commandKind != "homebrew-install" || packageKind != "formula" || packageIdentity != input.Target.Identity {
		return ErrConflict
	}
	var targets int64
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM operation_targets WHERE operation_id=$1 AND endpoint_id=$2`, operationID, deviceID).Scan(&targets); err != nil {
		return ErrUnavailable
	}
	if targets != 1 {
		return ErrConflict
	}
	return nil
}

func deviceSelfServiceInt64(value uint64) (int64, bool) {
	if value > uint64(math.MaxInt64) {
		return 0, false
	}
	return int64(value), true // #nosec G115 -- the MaxInt64 guard immediately above bounds the conversion.
}

func deviceSelfServiceUint64(value int64) (uint64, bool) {
	if value < 0 {
		return 0, false
	}
	return uint64(value), true // #nosec G115 -- the non-negative guard immediately above bounds the conversion.
}
