package command

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/devicescope"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (service *Store) Cancel(ctx context.Context, input CancelInput) (CancelResult, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil ||
		uint64(len(input.IdempotencyDigest)) != protocol.OperationCommandDigestBytes ||
		uint64(len(input.RequestFingerprint)) != protocol.OperationCommandDigestBytes {
		return CancelResult{}, ErrInvalid
	}
	ownerID, err := canonicalUUID(input.OwnerUserID)
	if err != nil {
		return CancelResult{}, ErrForbidden
	}
	sessionID, err := SessionOrAgentID(input.Agent, input.SessionID)
	if err != nil {
		return CancelResult{}, ErrForbidden
	}
	operationID, err := canonicalUUID(input.OperationID)
	if err != nil {
		return CancelResult{}, ErrNotFound
	}
	var result CancelResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := RequireOperationWriteAuthority(ctx, tx, input.Agent, ownerID, sessionID, now, authz.OperationsCancel); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrForbidden
			}
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(encode($1::bytea,'hex'),0))`, input.IdempotencyDigest); err != nil {
			return ErrUnavailable
		}
		var fingerprint []byte
		var storedOperation uuid.UUID
		var cancelled time.Time
		err = tx.QueryRow(ctx, `SELECT request_fingerprint,operation_id,cancelled_at FROM operation_cancel_receipts WHERE idempotency_digest=$1`, input.IdempotencyDigest).Scan(&fingerprint, &storedOperation, &cancelled)
		if err == nil {
			if !bytes.Equal(fingerprint, input.RequestFingerprint) || storedOperation != operationID {
				return ErrConflict
			}
			if err := requireStoredOperationCancelScope(ctx, tx, input.Agent, ownerID, sessionID, now, operationID); err != nil {
				return err
			}
			result = CancelResult{OperationID: operationID.String(), CancelledAt: cancelled.UTC(), Replayed: true}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if err := requireStoredOperationCancelScope(ctx, tx, input.Agent, ownerID, sessionID, now, operationID); err != nil {
			return err
		}
		var campaignChild bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM operation_campaign_children WHERE operation_id=$1
		)`, operationID).Scan(&campaignChild); err != nil {
			return ErrUnavailable
		}
		if campaignChild {
			return ErrConflict
		}
		changed, err := service.CancelAuthorizedInTx(ctx, tx, now, ownerID, operationID)
		if err != nil {
			return err
		}
		if !changed {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_cancel_receipts(idempotency_digest,request_fingerprint,operation_id,cancelled_at)VALUES($1,$2,$3,$4)`, input.IdempotencyDigest, input.RequestFingerprint, operationID, now); err != nil {
			return ErrUnavailable
		}
		result = CancelResult{OperationID: operationID.String(), CancelledAt: now.UTC()}
		if err := auth.RecordAgentResource(ctx, tx, operationID.String()); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return CancelResult{}, err
	}
	return result, nil
}

// requireStoredOperationCancelScope resolves operationID to all stored targets
// and requires a complete operations.cancel assignment covering every affected
// device before changing the parent operation. An operation with zero visible
// targets hides as ErrNotFound.
func requireStoredOperationCancelScope(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, operationID uuid.UUID) error {
	actor, err := resolveOperationActor(ctx, tx, agent, owner, session, now)
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT endpoint_id FROM operation_targets WHERE operation_id=$1 ORDER BY endpoint_id`, operationID)
	if err != nil {
		return ErrUnavailable
	}
	endpoints, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return ErrUnavailable
	}
	if len(endpoints) == 0 {
		return ErrNotFound
	}
	targets := make([]devicescope.Target, len(endpoints))
	for i, id := range endpoints {
		targets[i] = devicescope.Target{Kind: devicescope.TargetEndpoint, ID: id}
	}
	decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("operations.cancel", authz.OperationsCancel), targets...)
	if err != nil {
		return ErrUnavailable
	}
	if decision.Result == auth.Permit {
		return nil
	}
	anyVisible, err := auth.AnyReadableTargets(ctx, tx, actor, targets...)
	if err != nil {
		return ErrUnavailable
	}
	if !anyVisible {
		return ErrNotFound
	}
	return ErrForbidden
}

// CancelAuthorizedInTx atomically cancels every cancellable target for one
// operation after its caller has established actor authority in tx. A running
// target rejects the whole transaction; already terminal targets are retained.
func (service *Store) CancelAuthorizedInTx(ctx context.Context, tx pgx.Tx, now time.Time, ownerID, operationID uuid.UUID) (bool, error) {
	_, cancelled, err := service.cancelAuthorizedInTx(ctx, tx, now, ownerID, operationID, true)
	return cancelled > 0, err
}

// CancelNonRunningAuthorizedInTx cancels every queued, offered, or acknowledged
// target for one operation after its caller has established actor authority in
// tx, while leaving running and already terminal targets untouched. It returns
// the count of targets still running and the count cancelled.
func (service *Store) CancelNonRunningAuthorizedInTx(ctx context.Context, tx pgx.Tx, now time.Time, ownerID, operationID uuid.UUID) (int, int, error) {
	return service.cancelAuthorizedInTx(ctx, tx, now, ownerID, operationID, false)
}

func (service *Store) cancelAuthorizedInTx(ctx context.Context, tx pgx.Tx, now time.Time, ownerID, operationID uuid.UUID, refuseRunning bool) (int, int, error) {
	if service == nil || service.appender == nil || ctx == nil || tx == nil || now.IsZero() || ownerID == uuid.Nil || operationID == uuid.Nil {
		return 0, 0, ErrInvalid
	}
	rows, err := tx.Query(ctx, `SELECT endpoint_id FROM operation_targets WHERE operation_id=$1 ORDER BY endpoint_id`, operationID)
	if err != nil {
		return 0, 0, ErrUnavailable
	}
	endpoints, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return 0, 0, ErrUnavailable
	}
	if len(endpoints) == 0 {
		return 0, 0, ErrNotFound
	}
	if _, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=ANY($1::uuid[]) ORDER BY id FOR UPDATE`, endpoints); err != nil {
		return 0, 0, ErrUnavailable
	}
	rows, err = tx.Query(ctx, `SELECT endpoint_id,state,current_delivery_attempt_id FROM operation_targets
		WHERE operation_id=$1 AND endpoint_id=ANY($2::uuid[]) ORDER BY endpoint_id FOR UPDATE`, operationID, endpoints)
	if err != nil {
		return 0, 0, ErrUnavailable
	}
	var endpointID uuid.UUID
	var state TargetState
	var attempt *uuid.UUID
	var open, attempts []uuid.UUID
	found, running := 0, 0
	if _, err := pgx.ForEachRow(rows, []any{&endpointID, &state, &attempt}, func() error {
		found++
		if state == TargetRunning {
			running++
			return nil
		}
		if terminalTargetState(state) {
			return nil
		}
		open = append(open, endpointID)
		if attempt != nil {
			attempts = append(attempts, *attempt)
		}
		return nil
	}); err != nil || found != len(endpoints) {
		return 0, 0, ErrUnavailable
	}
	if refuseRunning && running > 0 {
		return 0, 0, ErrConflict
	}
	if len(open) == 0 {
		return running, 0, nil
	}
	if len(attempts) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='cancelled',terminal_at=$2,terminal_disposition='cancelled'
			WHERE id=ANY($1::uuid[]) AND state IN ('offered','acknowledged')`, attempts, now); err != nil {
			return 0, 0, ErrUnavailable
		}
	}
	cancelled, err := tx.Exec(ctx, `UPDATE operation_targets SET state='cancelled',terminal_at=$3,terminal_disposition='cancelled'
		WHERE operation_id=$1 AND endpoint_id=ANY($2::uuid[]) AND state IN ('queued','offered','acknowledged')`, operationID, open, now)
	if err != nil {
		return 0, 0, ErrUnavailable
	}
	if cancelled.RowsAffected() != int64(len(open)) {
		return 0, 0, ErrConflict
	}
	entries := make([]audit.Entry, 0, len(open))
	for _, endpointID := range open {
		entry, err := audit.NewOperationTargetTerminal(audit.Server(), operationID.String(), endpointID.String(), audit.OperationTargetCancelled, audit.OperationTerminalCancelled, now)
		if err != nil {
			return 0, 0, ErrUnavailable
		}
		entries = append(entries, entry)
	}
	if err := service.appendSet(ctx, tx, entries); err != nil {
		return 0, 0, ErrUnavailable
	}
	if running == 0 {
		entry, err := audit.NewOperationCancelled(ownerID.String(), operationID.String(), now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return 0, 0, ErrUnavailable
		}
	}
	return running, len(open), nil
}

// appendSet records many entries of one kind. An appender that has no set form
// records them one at a time.
func (service *Store) appendSet(ctx context.Context, tx pgx.Tx, entries []audit.Entry) error {
	if set, ok := service.appender.(interface {
		AppendSet(context.Context, pgx.Tx, []audit.Entry) error
	}); ok {
		return set.AppendSet(ctx, tx, entries)
	}
	for _, entry := range entries {
		if err := service.appender.Append(ctx, tx, entry); err != nil {
			return err
		}
	}
	return nil
}

func (service *Store) TerminalizeAuthorityTx(ctx context.Context, tx pgx.Tx, input AuthorityTerminalization) error {
	if service == nil || service.appender == nil || tx == nil || ctx == nil {
		return ErrUnavailable
	}
	endpointID, err := canonicalUUID(input.EndpointID)
	if err != nil {
		return ErrInvalid
	}
	now := input.At.UTC()
	if now.IsZero() {
		now, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
	}
	rows, err := tx.Query(ctx, `SELECT target.operation_id,target.endpoint_id,target.active_key_id,target.active_key_fingerprint,target.authority_version,
		target.policy_effective_revision,target.policy_envelope_digest,target.state,target.current_delivery_attempt_id,
		operation.expires_at,operation.request_digest,operation.command_kind,operation.package_kind,operation.package_identity
		FROM operation_targets target JOIN operations operation ON operation.id=target.operation_id
		WHERE target.endpoint_id=$1 AND target.state IN('queued','offered','acknowledged','running') ORDER BY target.operation_id FOR UPDATE OF target`, endpointID)
	if err != nil {
		return ErrUnavailable
	}
	var targets []lockedTargetState
	for rows.Next() {
		var target lockedTargetState
		var current *uuid.UUID
		if rows.Scan(&target.operationID, &target.endpointID, &target.activeKeyID, &target.activeKeyFingerprint, &target.authorityVersion, &target.policyRevision, &target.policyDigest, &target.state, &current, &target.expiresAt, &target.requestDigest, &target.commandKind, &target.packageKind, &target.packageID) != nil {
			rows.Close()
			return ErrUnavailable
		}
		if current != nil {
			target.currentAttemptID = *current
		}
		targets = append(targets, target)
	}
	rows.Close()
	if rows.Err() != nil {
		return ErrUnavailable
	}
	for _, target := range targets {
		disposition := "authority-revoked"
		if target.state == TargetRunning {
			disposition = "authority-revoked-postcondition-unavailable"
		}
		if err := terminalizeLockedTarget(ctx, service, tx, target, now, disposition); err != nil {
			return err
		}
	}
	return nil
}
