package command

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ReclaimLease applies PostgreSQL-time lease loss to one known attempt. Exact
// replay is accepted after the target has already been requeued or dead-lettered.
func (service *Store) ReclaimLease(ctx context.Context, endpointIDText, operationIDText, attemptIDText string) error {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return ErrInvalid
	}
	endpointID, err := canonicalUUID(endpointIDText)
	if err != nil {
		return ErrInvalid
	}
	operationID, err := canonicalUUID(operationIDText)
	if err != nil {
		return ErrInvalid
	}
	attemptID, err := canonicalUUID(attemptIDText)
	if err != nil {
		return ErrInvalid
	}
	return store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		target, err := lockTarget(ctx, tx, endpointID, operationID)
		if err != nil {
			return err
		}
		attempt, err := lockAttempt(ctx, tx, operationID, endpointID, attemptID)
		if err != nil {
			return err
		}
		if attempt.state == "lease-lost" && target.state == TargetQueued {
			return nil
		}
		if attempt.state == "dead-lettered" && target.state == TargetFailed {
			return nil
		}
		return reclaimLockedLease(ctx, service, tx, target, attempt, now)
	})
}

func reclaimLockedLease(ctx context.Context, service *Store, tx pgx.Tx, target lockedTargetState, attempt lockedAttemptState, now time.Time) error {
	attemptID := target.currentAttemptID
	if attemptID == uuid.Nil ||
		(target.state != TargetOffered && target.state != TargetAcknowledged) ||
		(attempt.state != "offered" && attempt.state != "acknowledged") ||
		attempt.leaseExpiresAt.After(now) {
		return ErrConflict
	}
	command, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts
		SET state='lease-lost', terminal_at=$2, terminal_disposition='lease-lost'
		WHERE id=$1 AND state IN ('offered','acknowledged')`, attemptID, now)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	command, err = tx.Exec(ctx, `UPDATE operation_targets
		SET state='queued', current_delivery_attempt_id=NULL, next_eligible_at=$3
		WHERE operation_id=$1 AND endpoint_id=$2
		  AND current_delivery_attempt_id=$4 AND state IN ('offered','acknowledged')`,
		target.operationID, target.endpointID, now.Add(operationRetryDelay(attempt.attemptNumber)), attemptID)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	if attempt.attemptNumber <= 0 {
		return ErrUnavailable
	}
	if uint64(attempt.attemptNumber) < protocol.OperationTransportMaximumDeliveryAttempts {
		return nil
	}
	target.state = TargetQueued
	target.currentAttemptID = uuid.Nil
	return deadLetterLockedTarget(ctx, service, tx, target, now)
}

func operationRetryDelay(attemptNumber int64) time.Duration {
	seconds := protocol.OperationTransportRetryBaseSeconds
	for current := int64(1); current < attemptNumber && seconds < protocol.OperationTransportRetryMaximumSeconds; current++ {
		if seconds > protocol.OperationTransportRetryMaximumSeconds/2 {
			seconds = protocol.OperationTransportRetryMaximumSeconds
			break
		}
		seconds *= 2
	}
	if seconds > protocol.OperationTransportRetryMaximumSeconds {
		seconds = protocol.OperationTransportRetryMaximumSeconds
	}
	return time.Duration(seconds) * time.Second
}

// ExpireDueTargets closes a protocol-bounded batch of non-running targets.
// The candidate read is deliberately unlocked; each mutation then acquires
// endpoint before target, matching every other operation lifecycle path.
func (service *Store) ExpireDueTargets(ctx context.Context) (int64, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return 0, ErrInvalid
	}
	var expired int64
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		rows, err := tx.Query(ctx, `SELECT target.endpoint_id, target.operation_id
			FROM operation_targets AS target
			JOIN operations AS operation ON operation.id=target.operation_id
			WHERE target.state IN ('queued','offered','acknowledged') AND operation.expires_at <= $1
			ORDER BY target.endpoint_id, target.operation_id LIMIT $2`,
			now, int64(protocol.OperationCommandOperationTargets))
		if err != nil {
			return ErrUnavailable
		}
		type candidate struct{ endpointID, operationID uuid.UUID }
		candidates := make([]candidate, 0)
		for rows.Next() {
			var item candidate
			if err := rows.Scan(&item.endpointID, &item.operationID); err != nil {
				rows.Close()
				return ErrUnavailable
			}
			candidates = append(candidates, item)
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		for _, item := range candidates {
			if _, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, item.endpointID); err != nil {
				return storeFault(err)
			}
			target, err := lockLifecycleTarget(ctx, tx, item.endpointID, item.operationID)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return ErrUnavailable
			}
			if terminalTargetState(target.state) || target.state == TargetRunning || target.expiresAt.After(now) {
				continue
			}
			if err := expireLockedTarget(ctx, service, tx, target, now); err != nil {
				return err
			}
			expired++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return expired, nil
}

func lockLifecycleTarget(ctx context.Context, tx pgx.Tx, endpointID, operationID uuid.UUID) (lockedTargetState, error) {
	var target lockedTargetState
	var current *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT target.operation_id,target.endpoint_id,target.active_key_id,target.active_key_fingerprint,target.authority_version,
		target.policy_effective_revision,target.policy_envelope_digest,target.state,target.current_delivery_attempt_id,
		operation.expires_at,operation.request_digest,operation.command_kind,operation.package_kind,operation.package_identity
		FROM operation_targets AS target JOIN operations AS operation ON operation.id=target.operation_id
		WHERE target.operation_id=$1 AND target.endpoint_id=$2 FOR UPDATE OF target`, operationID, endpointID).Scan(
		&target.operationID, &target.endpointID, &target.activeKeyID, &target.activeKeyFingerprint, &target.authorityVersion,
		&target.policyRevision, &target.policyDigest, &target.state, &current, &target.expiresAt,
		&target.requestDigest, &target.commandKind, &target.packageKind, &target.packageID)
	if current != nil {
		target.currentAttemptID = *current
	}
	return target, err
}
