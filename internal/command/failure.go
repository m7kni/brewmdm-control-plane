package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// AcceptFailure records a durable endpoint no-launch or post-start failure.
// A prelaunch report may arrive after lease reclaim, but only while no later
// attempt has made any progress; it never recreates acknowledgement or start
// evidence for that historical attempt.
func (service *Store) AcceptFailure(ctx context.Context, binding DeviceBinding, input protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	failureDigest, failureJSON, err := validatedProtocol(input)
	if err != nil || input.FailedAt > math.MaxInt64 {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	failedAt := int64(input.FailedAt) // #nosec G115 -- the protocol value is bounded above.
	endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err := parseIngress(binding, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.OperationFailureReceiptV1{}, ErrUnauthorized
	}
	journalDigest, err := decodeDigest(input.JournalDigest)
	if err != nil {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}

	var receipt protocol.OperationFailureReceiptV1
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		nowUnix := now.Unix()
		if err != nil || nowUnix < 0 {
			return ErrUnavailable
		}
		target, err := lockTarget(ctx, tx, endpointID, operationID)
		if err != nil {
			return err
		}
		if target.activeKeyID != keyID {
			return ErrUnauthorized
		}
		if err := lockDeviceAuthority(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
			return err
		}
		attempt, err := lockAttempt(ctx, tx, operationID, endpointID, attemptID)
		if err != nil {
			return err
		}
		if !bytes.Equal(attempt.offerDigest, offerDigest) {
			return ErrUnauthorized
		}

		var storedDigest, storedReceipt []byte
		err = tx.QueryRow(ctx, `SELECT failure_digest,receipt_json
			FROM operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&storedDigest, &storedReceipt)
		if err == nil {
			if !bytes.Equal(storedDigest, failureDigest) {
				return ErrConflict
			}
			decoded, err := protocol.DecodeOperationFailureReceiptV1(storedReceipt)
			if err != nil {
				return ErrUnavailable
			}
			receipt = decoded
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}

		current := target.currentAttemptID == attemptID
		preserveLeaseLost := false
		switch input.Stage {
		case "prelaunch":
			switch {
			case current && (target.state == TargetOffered || target.state == TargetAcknowledged) &&
				(attempt.state == "offered" || attempt.state == "acknowledged") && attempt.startedAt == nil:
				if len(attempt.journalDigest) != 0 && !bytes.Equal(attempt.journalDigest, journalDigest) {
					return ErrConflict
				}
			case target.state == TargetQueued && target.currentAttemptID == uuid.Nil &&
				attempt.state == "lease-lost" && attempt.startedAt == nil:
				if len(attempt.journalDigest) != 0 && !bytes.Equal(attempt.journalDigest, journalDigest) {
					return ErrConflict
				}
				progressed, err := historicalLeaseLostProgressed(ctx, tx, operationID, endpointID, attempt.attemptNumber)
				if err != nil {
					return ErrUnavailable
				}
				if progressed {
					return ErrConflict
				}
				preserveLeaseLost = true
			case !current:
				return ErrUnauthorized
			default:
				return ErrConflict
			}
		case "post-start":
			if !current {
				return ErrUnauthorized
			}
			if target.state != TargetRunning || attempt.state != "running" || attempt.startedAt == nil || !bytes.Equal(attempt.journalDigest, journalDigest) {
				return ErrConflict
			}
		default:
			return ErrInvalid
		}

		receipt = protocol.OperationFailureReceiptV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest,
			JournalDigest: input.JournalDigest, Stage: input.Stage, FailureReason: input.FailureReason,
			TargetState: string(TargetFailed), AcceptedAt: uint64(nowUnix),
		}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.BuildOperationBytesV1(receipt); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_failure_receipts
			(operation_id,endpoint_id,delivery_attempt_id,offer_digest,failure_digest,failure_json,receipt_json,
			journal_digest,stage,failure_reason,failed_at,accepted_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, operationID, endpointID, attemptID, offerDigest,
			failureDigest, failureJSON, receiptJSON, journalDigest, input.Stage, input.FailureReason, failedAt, now); err != nil {
			return storeFault(err)
		}
		disposition, auditDisposition := failureTerminalDisposition(input.FailureReason)
		if !preserveLeaseLost {
			command, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts
				SET state='completed',terminal_at=$2,terminal_disposition=$3
				WHERE id=$1 AND state IN ('offered','acknowledged','running')`, attemptID, now, disposition)
			if err != nil {
				return storeFault(err)
			}
			if command.RowsAffected() != 1 {
				return ErrConflict
			}
		}
		command, err := tx.Exec(ctx, `UPDATE operation_targets
			SET state='failed',terminal_at=$3,terminal_disposition=$4
			WHERE operation_id=$1 AND endpoint_id=$2
			  AND state IN ('queued','offered','acknowledged','running')`, operationID, endpointID, now, disposition)
		if err != nil {
			return storeFault(err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		entry, err := audit.NewOperationTargetTerminal(audit.Server(), operationID.String(), endpointID.String(), audit.OperationTargetFailed, auditDisposition, now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return protocol.OperationFailureReceiptV1{}, err
	}
	return receipt, nil
}

func failureTerminalDisposition(reason string) (string, audit.OperationTerminalDisposition) {
	switch reason {
	case "policy-changed":
		return "policy-changed", audit.OperationTerminalPolicyChanged
	case "policy-refresh-unavailable":
		return "policy-unavailable", audit.OperationTerminalPolicyUnavailable
	default:
		return "failed", audit.OperationTerminalFailed
	}
}

func historicalLeaseLostProgressed(ctx context.Context, tx pgx.Tx, operationID, endpointID uuid.UUID, attemptNumber int64) (bool, error) {
	var progressed bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (
		SELECT 1
		FROM operation_delivery_attempts AS later
		LEFT JOIN operation_acknowledgements AS acknowledgement ON acknowledgement.delivery_attempt_id=later.id
		LEFT JOIN operation_starts AS start_record ON start_record.delivery_attempt_id=later.id
		LEFT JOIN operation_result_receipts AS result_record
		  ON result_record.operation_id=later.operation_id
		 AND result_record.endpoint_id=later.endpoint_id
		 AND result_record.delivery_attempt_id=later.id
		WHERE later.operation_id=$1 AND later.endpoint_id=$2 AND later.attempt_number>$3
		  AND (later.state <> 'lease-lost' OR acknowledgement.delivery_attempt_id IS NOT NULL
		       OR start_record.delivery_attempt_id IS NOT NULL OR result_record.delivery_attempt_id IS NOT NULL)
	)`, operationID, endpointID, attemptNumber).Scan(&progressed)
	return progressed, err
}
