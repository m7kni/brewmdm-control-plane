package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (service *Store) Start(ctx context.Context, binding DeviceBinding, input protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	requestDigest, requestJSON, err := validatedProtocol(input)
	if err != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err := parseIngress(binding, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.OperationStartReceiptV1{}, ErrUnauthorized
	}
	preStateDigest, err := decodeDigest(input.PreStateDigest)
	if err != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	journalDigest, err := decodeDigest(input.JournalDigest)
	if err != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	policyDigest, err := decodeDigest(input.PolicyIdentity.AuthenticatedEnvelopeDigest)
	if err != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	var receipt protocol.OperationStartReceiptV1
	var policyChanged bool
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		selected, err := policyservice.LockSelectedCoordinates(ctx, tx, endpointID)
		if err != nil {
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
		if err := target.requireExecutor(ctx, tx, sessionID); err != nil {
			return err
		}
		attempt, err := lockAttempt(ctx, tx, operationID, endpointID, attemptID)
		if err != nil {
			return err
		}
		if target.currentAttemptID != attemptID || !bytes.Equal(attempt.offerDigest, offerDigest) {
			return ErrUnauthorized
		}
		now, err = store.DatabaseNow(ctx, tx)
		nowUnix := now.Unix()
		if err != nil || nowUnix < 0 {
			return ErrUnavailable
		}
		if err := validateLockedDeviceSession(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
			return err
		}
		if len(attempt.startRequestDigest) != 0 {
			if !bytes.Equal(attempt.startRequestDigest, requestDigest) {
				return ErrConflict
			}
			decoded, err := protocol.DecodeOperationStartReceiptV1(attempt.startReceiptJSON)
			if err != nil {
				return ErrUnavailable
			}
			receipt = decoded
			return nil
		}
		if target.linux {
			if err := requireLinuxFormulaEvidence(ctx, tx, endpointID, target.commandKind, target.packageID, target.policyRevision); err != nil {
				return err
			}
		}
		if target.state != TargetAcknowledged || attempt.state != "acknowledged" {
			return ErrConflict
		}
		if !attempt.leaseExpiresAt.After(now) || !bytes.Equal(attempt.journalDigest, journalDigest) {
			return ErrConflict
		}
		if !target.expiresAt.After(now) {
			if err := expireLockedTarget(ctx, service, tx, target, now); err != nil {
				return err
			}
			policyChanged = true
			return nil
		}
		if input.PolicyIdentity.EffectiveRevision > uint64(math.MaxInt64) || target.policyRevision != int64(input.PolicyIdentity.EffectiveRevision) || !bytes.Equal(target.policyDigest, policyDigest) {
			if err := failLockedTarget(ctx, service, tx, target, now, "policy-changed"); err != nil {
				return err
			}
			policyChanged = true
			return nil
		}
		var revision int64
		var currentDigest []byte
		if err := tx.QueryRow(ctx, `SELECT effective_revision,authenticated_envelope_digest FROM policy_effective_bundles
			WHERE device_id=$1 AND baseline_revision=$2 AND signing_epoch=$3
			ORDER BY effective_revision DESC LIMIT 1`, endpointID, selected.BaselineRevision, selected.SigningEpoch).Scan(&revision, &currentDigest); err != nil || revision != target.policyRevision || !bytes.Equal(currentDigest, target.policyDigest) {
			if err := failLockedTarget(ctx, service, tx, target, now, "policy-changed"); err != nil {
				return err
			}
			policyChanged = true
			return nil
		}
		if err := admitTargetVersionCeilings(ctx, tx, target, selected.BaselineRevision); errors.Is(err, ErrVersionCeiling) {
			if err := failLockedTarget(ctx, service, tx, target, now, "policy-changed"); err != nil {
				return err
			}
			policyChanged = true
			return nil
		} else if err != nil {
			return err
		}
		receipt = protocol.OperationStartReceiptV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest,
			State: "running", PolicyIdentity: input.PolicyIdentity, AcceptedAt: uint64(nowUnix),
		}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.BuildOperationBytesV1(receipt); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_starts
			(delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,
			pre_state_digest,policy_effective_revision,policy_envelope_digest,started_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, attemptID, operationID, endpointID, offerDigest,
			requestDigest, requestJSON, receiptJSON, preStateDigest, target.policyRevision, target.policyDigest, now); err != nil {
			return storeFault(err)
		}
		command, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='running' WHERE id=$1 AND state='acknowledged'`, attemptID)
		if err != nil {
			return storeFault(err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		command, err = tx.Exec(ctx, `UPDATE operation_targets SET state='running',offer_block_reason=NULL WHERE operation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3 AND state='acknowledged'`, operationID, endpointID, attemptID)
		if err != nil {
			return storeFault(err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	if err != nil {
		return protocol.OperationStartReceiptV1{}, err
	}
	if policyChanged {
		return protocol.OperationStartReceiptV1{}, ErrConflict
	}
	return receipt, nil
}

func expireLockedTarget(ctx context.Context, service *Store, tx pgx.Tx, target lockedTargetState, now time.Time) error {
	if target.currentAttemptID != uuid.Nil {
		if _, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='expired',terminal_at=$2,terminal_disposition='expired' WHERE id=$1 AND state IN ('offered','acknowledged')`, target.currentAttemptID, now); err != nil {
			return storeFault(err)
		}
	}
	command, err := tx.Exec(ctx, `UPDATE operation_targets SET state='expired',terminal_at=$3,terminal_disposition='expired' WHERE operation_id=$1 AND endpoint_id=$2 AND state IN ('queued','offered','acknowledged')`, target.operationID, target.endpointID, now)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	entry, err := audit.NewOperationTargetTerminal(audit.Server(), target.operationID.String(), target.endpointID.String(), audit.OperationTargetExpired, audit.OperationTerminalExpired, now)
	if err != nil || service.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

func failLockedTarget(ctx context.Context, service *Store, tx pgx.Tx, target lockedTargetState, now time.Time, disposition string) error {
	if target.currentAttemptID != uuid.Nil {
		if _, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='completed',terminal_at=$2,terminal_disposition=$3 WHERE id=$1 AND state IN ('offered','acknowledged')`, target.currentAttemptID, now, disposition); err != nil {
			return storeFault(err)
		}
	}
	command, err := tx.Exec(ctx, `UPDATE operation_targets SET state='failed',terminal_at=$3,terminal_disposition=$4 WHERE operation_id=$1 AND endpoint_id=$2 AND state IN ('queued','offered','acknowledged')`, target.operationID, target.endpointID, now, disposition)
	if err != nil {
		return storeFault(err)
	}
	if command.RowsAffected() != 1 {
		return ErrConflict
	}
	entry, err := audit.NewOperationTargetTerminal(audit.Server(), target.operationID.String(), target.endpointID.String(), audit.OperationTargetFailed, audit.OperationTerminalDisposition(disposition), now)
	if err != nil || service.appender.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}
