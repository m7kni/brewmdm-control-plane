package ubuntuupdates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	defaultRequestLifetime = time.Duration(protocol.UbuntuSecurityUpdateV1DefaultRequestLifetimeMilliseconds) * time.Millisecond
	maxRequestLifetime     = time.Duration(protocol.UbuntuSecurityUpdateV1MaximumRequestLifetimeMilliseconds) * time.Millisecond
	deliveryCheckBudget    = 250 * time.Millisecond
	expirySweepBatchSize   = 100
)

// Signer validates the host's pinned policy key and signs Ubuntu security
// update payloads under the caller's policy-state-locked transaction.
type Signer interface {
	UbuntuUpdateKey(ctx context.Context, tx pgx.Tx, instanceID uuid.UUID, pinnedEpoch int64, pinnedFingerprint string) (epoch int64, hold string, err error)
	SignUbuntuSecurityUpdate(ctx context.Context, tx pgx.Tx, epoch int64, instanceID uuid.UUID, payload []byte) (string, error)
}

// Service owns the control-plane lifecycle for authorised Ubuntu 24.04
// security updates.
type Service struct {
	pool   *pgxpool.Pool
	signer Signer
}

// NewService constructs an Ubuntu security update service backed by pool and signer.
func NewService(pool *pgxpool.Pool, signer Signer) *Service {
	return &Service{pool: pool, signer: signer}
}

type activeDevice struct {
	id        uuid.UUID
	instance  uuid.UUID
	keyDigest [sha256.Size]byte
	now       time.Time
}

func (s *Service) withDevice(ctx context.Context, token endpoint.SessionTokenDigest, use func(pgx.Tx, activeDevice) error) error {
	if s == nil || s.pool == nil || s.signer == nil || ctx == nil || len(token) != sha256.Size {
		return ErrUnavailable
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := policy.LockStateForShare(ctx, tx); err != nil {
			return ErrUnavailable
		}
		session, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		var dev activeDevice
		if dev.id, err = canonicalid.Read(session.DeviceID); err != nil {
			return ErrUnavailable
		}
		var platform string
		var publicKey []byte
		err = tx.QueryRow(ctx, `SELECT i.instance_id, e.platform, k.public_key
			FROM brewmdm_instance_identity i, managed_endpoints e, device_keys k
			WHERE i.singleton AND e.id=$1 AND k.id=$2 AND k.device_id=$1 AND k.status='active'`,
			dev.id, session.KeyID).Scan(&dev.instance, &platform, &publicKey)
		if err != nil {
			return ErrUnavailable
		}
		if platform != "linux" {
			return ErrInvalid
		}
		dev.keyDigest = sha256.Sum256(publicKey)
		if dev.now, err = store.DatabaseNow(ctx, tx); err != nil {
			return ErrUnavailable
		}
		return use(tx, dev)
	})
	for _, known := range []error{ErrInvalid, ErrConflict, ErrUnauthorized} {
		if errors.Is(err, known) {
			return err
		}
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// RecordStatus stores the latest runner readiness, switch/trust state, pinned
// key epoch/fingerprint, reboot state and verified noble-security assessment
// reported by an active Linux device.
func (s *Service) RecordStatus(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) error {
	status, err := protocol.DecodeUbuntuSecurityUpdateStatusV1(raw)
	if err != nil {
		return ErrInvalid
	}
	var keyEpoch *int64
	var keyFingerprint *string
	if status.TrustState == protocol.UbuntuSecurityUpdateV1TrustStateReady {
		if status.KeyEpoch == nil || status.KeyFingerprint == nil || *status.KeyEpoch == 0 {
			return ErrInvalid
		}
		epoch := int64(*status.KeyEpoch) // #nosec G115 -- bounded by protocol maximumInteger.
		keyEpoch = &epoch
		keyFingerprint = status.KeyFingerprint
	}
	var observationID *uuid.UUID
	var observedAt, indexDate, indexExpiresAt *time.Time
	var assessmentJSON []byte
	if status.Assessment.State == protocol.UbuntuSecurityUpdateV1AssessmentStateComplete {
		obsID, err := canonicalid.Read(*status.Assessment.ObservationID)
		if err != nil {
			return ErrInvalid
		}
		obsTime, err := time.Parse(time.RFC3339, *status.Assessment.ObservedAt)
		if err != nil {
			return ErrInvalid
		}
		idxDate, err := time.Parse(time.RFC3339, *status.Assessment.IndexDate)
		if err != nil {
			return ErrInvalid
		}
		idxExp, err := time.Parse(time.RFC3339, *status.Assessment.IndexExpiresAt)
		if err != nil {
			return ErrInvalid
		}
		encoded, err := json.Marshal(status.Assessment)
		if err != nil {
			return ErrInvalid
		}
		obsUTC := obsTime.UTC()
		idxDateUTC := idxDate.UTC()
		idxExpUTC := idxExp.UTC()
		observationID = &obsID
		observedAt = &obsUTC
		indexDate = &idxDateUTC
		indexExpiresAt = &idxExpUTC
		assessmentJSON = encoded
	}
	return s.withDevice(ctx, token, func(tx pgx.Tx, dev activeDevice) error {
		_, err := tx.Exec(ctx, `INSERT INTO ubuntu_security_update_devices (
				device_id, runner_version, switch_state, trust_state,
				key_epoch, key_fingerprint, last_refusal, reboot_required,
				assessment_state, observation_id, observed_at, index_date,
				index_expires_at, assessment, status_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
			ON CONFLICT (device_id) DO UPDATE SET
				runner_version = excluded.runner_version,
				switch_state = excluded.switch_state,
				trust_state = excluded.trust_state,
				key_epoch = excluded.key_epoch,
				key_fingerprint = excluded.key_fingerprint,
				last_refusal = excluded.last_refusal,
				reboot_required = excluded.reboot_required,
				assessment_state = excluded.assessment_state,
				observation_id = excluded.observation_id,
				observed_at = excluded.observed_at,
				index_date = excluded.index_date,
				index_expires_at = excluded.index_expires_at,
				assessment = excluded.assessment,
				status_at = excluded.status_at`,
			dev.id, status.RunnerVersion, status.SwitchState, status.TrustState,
			keyEpoch, keyFingerprint, status.LastRefusal, status.RebootRequired,
			status.Assessment.State, observationID, observedAt, indexDate,
			indexExpiresAt, assessmentJSON, dev.now)
		if err != nil {
			return ErrUnavailable
		}
		return nil
	})
}

// NextWork polls for signed Ubuntu security update work for an active Linux
// device. Inside one transaction locking policy state, the device and its
// pending request, it expires past-due work, rechecks live requester and agent
// credential authority, checks pinned key eligibility, signs once and returns
// the signed envelope. If a request is already delivered and unexpired, it
// returns the exact persisted signed envelope without re-signing.
func (s *Service) NextWork(ctx context.Context, token endpoint.SessionTokenDigest) (*WorkDocument, error) {
	var answer *WorkDocument
	err := s.withDevice(ctx, token, func(tx pgx.Tx, dev activeDevice) error {
		if _, err := tx.Exec(ctx, `UPDATE ubuntu_security_update_devices SET last_polled_at=$2 WHERE device_id=$1`, dev.id, dev.now); err != nil {
			return ErrUnavailable
		}
		type openRow struct {
			runID             uuid.UUID
			observationID     uuid.UUID
			indexExpiresAt    time.Time
			requestedByUserID uuid.UUID
			agentUseID        uuid.NullUUID
			packagesRaw       []byte
			state             string
			expiresAt         time.Time
			payload           []byte
			payloadDigest     []byte
			signature         *string
		}
		var req openRow
		err := tx.QueryRow(ctx, `SELECT run_id, observation_id, index_expires_at,
				requested_by_user_id, agent_use_id, packages, state, expires_at,
				payload, payload_digest, signature
			FROM ubuntu_security_update_requests
			WHERE device_id=$1 AND state IN ('waiting-for-host', 'delivered')
			FOR UPDATE`, dev.id).Scan(
			&req.runID, &req.observationID, &req.indexExpiresAt,
			&req.requestedByUserID, &req.agentUseID, &req.packagesRaw, &req.state, &req.expiresAt,
			&req.payload, &req.payloadDigest, &req.signature,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		if !req.expiresAt.After(dev.now) {
			return expireLockedRequest(ctx, tx, req.runID, dev.id, dev.now)
		}
		// Already delivered and unexpired (lost reply): return the exact same
		// persisted signed envelope without re-signing or minting a new runId.
		if req.state == StateDelivered {
			if len(req.payload) == 0 || req.signature == nil || len(req.payloadDigest) != sha256.Size {
				return ErrUnavailable
			}
			envelope, err := protocol.EncodeUbuntuSecurityUpdateEnvelopeV1(req.payload, *req.signature)
			if err != nil {
				return ErrUnavailable
			}
			answer = &WorkDocument{
				Envelope: envelope,
				Digest:   base64.RawURLEncoding.EncodeToString(req.payloadDigest),
			}
			return nil
		}
		// waiting-for-host: verify host readiness, live requester authority and
		// signing-key eligibility before signing once.
		var switchState, trustState string
		var keyEpoch *int64
		var keyFingerprint *string
		err = tx.QueryRow(ctx, `SELECT switch_state, trust_state, key_epoch, key_fingerprint
			FROM ubuntu_security_update_devices WHERE device_id=$1`, dev.id).Scan(
			&switchState, &trustState, &keyEpoch, &keyFingerprint,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		if switchState != protocol.UbuntuSecurityUpdateV1SwitchStateEnabled ||
			trustState != protocol.UbuntuSecurityUpdateV1TrustStateReady ||
			keyEpoch == nil || keyFingerprint == nil {
			return nil
		}
		deadline := time.Now().Add(deliveryCheckBudget)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		delivery, err := auth.CheckDelivery(ctx, tx, auth.Pending{
			RequestID: req.runID,
			UserID:    req.requestedByUserID,
			TokenUse:  req.agentUseID,
			Operation: auth.OperationFor("operations.create", authz.OperationsCreate),
			Target:    devicescope.Target{Kind: devicescope.TargetEndpoint, ID: dev.id},
			ExpiresAt: req.expiresAt,
		}, deadline)
		if err != nil {
			return ErrUnavailable
		}
		switch delivery.Result {
		case auth.Defer:
			return nil
		case auth.Close:
			if delivery.Reason == string(audit.AccessDeliveryExpired) {
				return expireLockedRequest(ctx, tx, req.runID, dev.id, dev.now)
			}
			if _, err := tx.Exec(ctx, `UPDATE ubuntu_security_update_requests
				SET state='closed', closed_reason='requester-ended', payload=NULL, signature=NULL
				WHERE run_id=$1 AND state='waiting-for-host'`, req.runID); err != nil {
				return ErrUnavailable
			}
			if err := audit.AppendUbuntuSecurityUpdate(ctx, tx, audit.UbuntuSecurityUpdate{
				Event:    audit.UbuntuSecurityUpdateClosed,
				RunID:    req.runID,
				DeviceID: dev.id,
				Reason:   audit.UbuntuSecurityUpdateClosedReasonRequesterEnded,
				At:       dev.now,
			}); err != nil {
				return ErrUnavailable
			}
			return nil
		case auth.Allow:
		default:
			return ErrUnavailable
		}
		epoch, _, err := s.signer.UbuntuUpdateKey(ctx, tx, dev.instance, *keyEpoch, *keyFingerprint)
		if err != nil {
			return ErrUnavailable
		}
		if epoch == 0 {
			return nil
		}
		var packages []protocol.UbuntuSecurityUpdatePlanPackageV1
		if err := json.Unmarshal(req.packagesRaw, &packages); err != nil || len(packages) == 0 {
			return ErrUnavailable
		}
		issuedAt := dev.now.UTC().Truncate(time.Millisecond)
		expiresAt := req.expiresAt.UTC().Truncate(time.Millisecond)
		if !expiresAt.After(issuedAt) {
			return expireLockedRequest(ctx, tx, req.runID, dev.id, dev.now)
		}
		if expiresAt.Sub(issuedAt) > maxRequestLifetime {
			expiresAt = issuedAt.Add(maxRequestLifetime)
		}
		payload := protocol.UbuntuSecurityUpdatePayloadV1{
			InstanceID:      dev.instance.String(),
			SigningKeyEpoch: uint64(epoch), // #nosec G115 -- UbuntuUpdateKey returns positive epoch.
			DeviceID:        dev.id.String(),
			DeviceKeySHA256: base64.RawURLEncoding.EncodeToString(dev.keyDigest[:]),
			RunID:           req.runID.String(),
			ObservationID:   req.observationID.String(),
			IndexExpiresAt:  req.indexExpiresAt.UTC().Format(time.RFC3339),
			Distribution:    protocol.UbuntuSecurityUpdateV1Distribution,
			Release:         protocol.UbuntuSecurityUpdateV1Release,
			Suite:           protocol.UbuntuSecurityUpdateV1Suite,
			Origin:          protocol.UbuntuSecurityUpdateV1Origin,
			IssuedAt:        uint64(issuedAt.UnixMilli()),  // #nosec G115 -- post-epoch UTC time.
			ExpiresAt:       uint64(expiresAt.UnixMilli()), // #nosec G115 -- strictly after issuedAt.
			Packages:        packages,
		}
		payloadBytes, err := protocol.EncodeUbuntuSecurityUpdatePayloadV1(payload)
		if err != nil {
			return ErrUnavailable
		}
		signature, err := s.signer.SignUbuntuSecurityUpdate(ctx, tx, epoch, dev.instance, payloadBytes)
		if err != nil {
			return ErrUnavailable
		}
		envelope, err := protocol.EncodeUbuntuSecurityUpdateEnvelopeV1(payloadBytes, signature)
		if err != nil {
			return ErrUnavailable
		}
		payloadDigest := sha256.Sum256(payloadBytes)
		tag, err := tx.Exec(ctx, `UPDATE ubuntu_security_update_requests
			SET state='delivered',
				signing_key_epoch=$2,
				device_key_sha256=$3,
				issued_at=$4,
				delivered_at=$5,
				payload=$6,
				payload_digest=$7,
				signature=$8
			WHERE run_id=$1 AND state='waiting-for-host'`,
			req.runID, epoch, dev.keyDigest[:], issuedAt, dev.now, payloadBytes, payloadDigest[:], signature)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
		if err := audit.AppendUbuntuSecurityUpdate(ctx, tx, audit.UbuntuSecurityUpdate{
			Event:           audit.UbuntuSecurityUpdateDelivered,
			RunID:           req.runID,
			DeviceID:        dev.id,
			SigningKeyEpoch: epoch,
			At:              dev.now,
		}); err != nil {
			return ErrUnavailable
		}
		answer = &WorkDocument{
			Envelope: envelope,
			Digest:   base64.RawURLEncoding.EncodeToString(payloadDigest[:]),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return answer, nil
}

// RecordResult validates and persists execution evidence reported by an active
// Linux device against its persisted signed request. Identical replays return
// status "replayed"; conflicting bodies for an already-recorded run return
// ErrConflict.
func (s *Service) RecordResult(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (ResultReceipt, error) {
	result, err := protocol.DecodeUbuntuSecurityUpdateResultV1(raw)
	if err != nil {
		return ResultReceipt{}, ErrInvalid
	}
	runID, err := canonicalid.Read(result.RunID)
	if err != nil {
		return ResultReceipt{}, ErrInvalid
	}
	rawDigest := sha256.Sum256(raw)
	receipt := ResultReceipt{RunID: result.RunID, Status: ResultStatusCommitted}
	err = s.withDevice(ctx, token, func(tx pgx.Tx, dev activeDevice) error {
		if result.InstanceID != dev.instance.String() || result.DeviceID != dev.id.String() {
			return ErrInvalid
		}
		var (
			state            string
			packagesRaw      []byte
			deliveredAt      *time.Time
			deviceKeySHA256  []byte
			payloadDigest    []byte
			resultDigest     []byte
			resultReceivedAt *time.Time
		)
		err := tx.QueryRow(ctx, `SELECT state, packages, delivered_at, device_key_sha256,
				payload_digest, result_digest, result_received_at
			FROM ubuntu_security_update_requests
			WHERE run_id=$1 AND device_id=$2
			FOR UPDATE`, runID, dev.id).Scan(
			&state, &packagesRaw, &deliveredAt, &deviceKeySHA256,
			&payloadDigest, &resultDigest, &resultReceivedAt,
		)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalid
		}
		if err != nil {
			return ErrUnavailable
		}
		if deliveredAt == nil || len(deviceKeySHA256) != sha256.Size || len(payloadDigest) != sha256.Size {
			return ErrInvalid
		}
		if base64.RawURLEncoding.EncodeToString(deviceKeySHA256) != result.DeviceKeySHA256 ||
			base64.RawURLEncoding.EncodeToString(payloadDigest) != result.RequestDigest {
			return ErrInvalid
		}
		var planned []protocol.UbuntuSecurityUpdatePlanPackageV1
		if err := json.Unmarshal(packagesRaw, &planned); err != nil {
			return ErrUnavailable
		}
		if len(planned) != len(result.Packages) {
			return ErrInvalid
		}
		for i, want := range planned {
			got := result.Packages[i]
			if got.Name != want.Name || got.Architecture != want.Architecture ||
				got.ExpectedInstalled != want.Installed || got.ExpectedCandidate != want.Candidate {
				return ErrInvalid
			}
		}
		if resultReceivedAt != nil {
			if bytes.Equal(resultDigest, rawDigest[:]) {
				receipt.Status = ResultStatusReplayed
				return nil
			}
			return conflict(ConflictResultConflict)
		}
		if state != StateDelivered && state != StateExpired {
			return conflict(ConflictResultConflict)
		}
		var startedAt *time.Time
		if result.StartedAt != nil {
			at := time.UnixMilli(int64(*result.StartedAt)).UTC() // #nosec G115 -- bounded by protocol maximumInteger.
			startedAt = &at
		}
		finishedAt := time.UnixMilli(int64(result.FinishedAt)).UTC() // #nosec G115 -- bounded by protocol maximumInteger.
		var dpkgExitCode *int16
		if result.DpkgExitCode != nil {
			code := int16(*result.DpkgExitCode) // #nosec G115 -- bounded by protocol dpkgExitCode (255).
			dpkgExitCode = &code
		}
		outcomesJSON, err := json.Marshal(result.Packages)
		if err != nil {
			return ErrInvalid
		}
		if _, err := tx.Exec(ctx, `UPDATE ubuntu_security_update_requests
			SET state=$2,
				refusal_reason=$3,
				started_at=$4,
				finished_at=$5,
				reboot_required_before=$6,
				reboot_required_after=$7,
				dpkg_exit_code=$8,
				package_outcomes=$9,
				result_digest=$10,
				result_received_at=$11,
				payload=NULL,
				signature=NULL
			WHERE run_id=$1`,
			runID, result.Outcome, result.RefusalReason, startedAt, finishedAt,
			result.RebootRequiredBefore, result.RebootRequiredAfter, dpkgExitCode,
			outcomesJSON, rawDigest[:], dev.now); err != nil {
			return ErrUnavailable
		}
		refusalReason := ""
		if result.RefusalReason != nil {
			refusalReason = *result.RefusalReason
		}
		if err := audit.AppendUbuntuSecurityUpdate(ctx, tx, audit.UbuntuSecurityUpdate{
			Event:         audit.UbuntuSecurityUpdateCompleted,
			RunID:         runID,
			DeviceID:      dev.id,
			Outcome:       result.Outcome,
			RefusalReason: refusalReason,
			At:            dev.now,
		}); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return ResultReceipt{}, err
	}
	return receipt, nil
}

// ExpireDueRequests expires one bounded batch of past-due open Ubuntu security
// update requests and records an audit event for each.
func (s *Service) ExpireDueRequests(ctx context.Context) (int64, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return 0, ErrUnavailable
	}
	var expired int64
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		type dueRow struct {
			runID    uuid.UUID
			deviceID uuid.UUID
		}
		rows, err := tx.Query(ctx, `SELECT run_id, device_id
			FROM ubuntu_security_update_requests
			WHERE state IN ('waiting-for-host', 'delivered') AND expires_at <= $1
			ORDER BY expires_at ASC, run_id ASC
			LIMIT $2
			FOR UPDATE SKIP LOCKED`, now, expirySweepBatchSize)
		if err != nil {
			return ErrUnavailable
		}
		var due []dueRow
		for rows.Next() {
			var item dueRow
			if err := rows.Scan(&item.runID, &item.deviceID); err != nil {
				rows.Close()
				return ErrUnavailable
			}
			due = append(due, item)
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		for _, item := range due {
			if err := expireLockedRequest(ctx, tx, item.runID, item.deviceID, now); err != nil {
				return err
			}
			expired++
		}
		return nil
	})
	if err != nil {
		return 0, ErrUnavailable
	}
	return expired, nil
}

func expireLockedRequest(ctx context.Context, tx pgx.Tx, runID, deviceID uuid.UUID, now time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE ubuntu_security_update_requests
		SET state='expired', payload=NULL, signature=NULL
		WHERE run_id=$1 AND state IN ('waiting-for-host', 'delivered')`, runID)
	if err != nil {
		return ErrUnavailable
	}
	if tag.RowsAffected() == 0 {
		return nil
	}
	if err := audit.AppendUbuntuSecurityUpdate(ctx, tx, audit.UbuntuSecurityUpdate{
		Event:    audit.UbuntuSecurityUpdateExpired,
		RunID:    runID,
		DeviceID: deviceID,
		Reason:   audit.UbuntuSecurityUpdateExpiredReasonWindowExpired,
		At:       now,
	}); err != nil {
		return ErrUnavailable
	}
	return nil
}

func expireDueForDevice(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, now time.Time) error {
	rows, err := tx.Query(ctx, `SELECT run_id
		FROM ubuntu_security_update_requests
		WHERE device_id=$1 AND state IN ('waiting-for-host', 'delivered') AND expires_at <= $2
		FOR UPDATE`, deviceID, now)
	if err != nil {
		return ErrUnavailable
	}
	var ids []uuid.UUID
	for rows.Next() {
		var id uuid.UUID
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		ids = append(ids, id)
	}
	rows.Close()
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for _, id := range ids {
		if err := expireLockedRequest(ctx, tx, id, deviceID, now); err != nil {
			return err
		}
	}
	return nil
}

func expireDueForRun(ctx context.Context, tx pgx.Tx, runID uuid.UUID, now time.Time) error {
	var deviceID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT device_id
		FROM ubuntu_security_update_requests
		WHERE run_id=$1 AND state IN ('waiting-for-host', 'delivered') AND expires_at <= $2
		FOR UPDATE`, runID, now).Scan(&deviceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return ErrUnavailable
	}
	return expireLockedRequest(ctx, tx, runID, deviceID, now)
}
