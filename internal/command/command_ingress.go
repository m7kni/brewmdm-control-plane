package command

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// StoreCommandOutputChunk persists the existing protocol output-chunk family
// against a command attempt. The payload is a strict, closed-category output
// summary; it is still passed through the command redaction boundary before it
// is stored.
func (s *Store) StoreCommandOutputChunk(ctx context.Context, endpointID string, input protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error) {
	_, chunkJSON, err := validatedProtocol(input)
	if s == nil || s.pool == nil || ctx == nil || err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	input, err = protocol.DecodeOperationOutputChunkV1(chunkJSON)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	operationID, attemptID, endpoint, offerDigest, err := commandIngressCoordinates(endpointID, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, err
	}
	payload, err := base64.RawURLEncoding.DecodeString(input.Payload)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	payloadDigest, err := decodeDigest(input.PayloadDigest)
	computedPayloadDigest := sha256.Sum256(payload)
	if err != nil || !bytes.Equal(payloadDigest, computedPayloadDigest[:]) {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	if _, err := protocol.DecodeOperationOutputSummaryV1(payload); err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	redacted := []byte(RedactOutput(string(payload)))
	if !bytes.Equal(redacted, payload) {
		// The summary vocabulary is closed. A redaction changing it means the
		// endpoint did not send a valid persistable derived summary.
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}

	var receipt protocol.OperationOutputChunkReceiptV1
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := requireActiveDevice(ctx, tx, endpoint); err != nil {
			return err
		}
		storedOffer, state, current, err := lockCommandAttempt(ctx, tx, operationID, endpoint, attemptID)
		if err != nil {
			return err
		}
		if state != "offered" || current != attemptID || !bytes.Equal(storedOffer, offerDigest) {
			return ErrUnauthorized
		}
		// Only the current attempt can finish the command, so what an earlier
		// one stored is dead and would hold its ordinals.
		if _, err := tx.Exec(ctx, `DELETE FROM command_output_chunks WHERE invocation_id=$1 AND endpoint_id=$2 AND delivery_attempt_id<>$3`, operationID, endpoint, attemptID); err != nil {
			return storeFault(err)
		}
		var storedAttempt string
		var storedOfferDigest, storedPayloadDigest, storedPayload, storedReceipt []byte
		err = tx.QueryRow(ctx, `SELECT delivery_attempt_id::text,offer_digest,payload_digest,payload,receipt_json FROM command_output_chunks WHERE invocation_id=$1 AND endpoint_id=$2 AND ordinal=$3`, operationID, endpoint, input.Ordinal).Scan(&storedAttempt, &storedOfferDigest, &storedPayloadDigest, &storedPayload, &storedReceipt)
		if err == nil {
			if storedAttempt != attemptID.String() || !bytes.Equal(storedOfferDigest, offerDigest) {
				return ErrConflict
			}
			if bytes.Equal(storedPayloadDigest, payloadDigest) && bytes.Equal(storedPayload, redacted) {
				receipt, err = protocol.DecodeOperationOutputChunkReceiptV1(storedReceipt)
				if err != nil {
					return ErrUnavailable
				}
				return nil
			}
			// The attempt has no result yet, so a second run of it replaces
			// what the first run sent from this ordinal on.
			if _, err := tx.Exec(ctx, `DELETE FROM command_output_chunks WHERE invocation_id=$1 AND endpoint_id=$2 AND ordinal>=$3`, operationID, endpoint, input.Ordinal); err != nil {
				return storeFault(err)
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var next, total int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(ordinal)+1,0),COALESCE(sum(octet_length(payload)),0) FROM command_output_chunks WHERE invocation_id=$1 AND endpoint_id=$2`, operationID, endpoint).Scan(&next, &total); err != nil {
			return ErrUnavailable
		}
		if next < 0 || total < 0 || uint64(next) != input.Ordinal {
			return ErrConflict
		}
		if uint64(total) > protocol.OperationOutputTotalBytes || uint64(len(redacted)) > protocol.OperationOutputTotalBytes-uint64(total) {
			return ErrInvalid
		}
		receipt = protocol.OperationOutputChunkReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, Ordinal: input.Ordinal, PayloadDigest: input.PayloadDigest, AcceptedAt: uint64(now.Unix())} // #nosec G115 -- the non-negative database time check above bounds the conversion.
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.DecodeOperationOutputChunkReceiptV1(receiptJSON); err != nil {
			return ErrUnavailable
		}
		_, err = tx.Exec(ctx, `INSERT INTO command_output_chunks(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,ordinal,payload_digest,payload,chunk_json,receipt_json,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, operationID, endpoint, attemptID, offerDigest, input.Ordinal, payloadDigest, redacted, chunkJSON, receiptJSON, now)
		if err != nil {
			return storeFault(err)
		}
		return nil
	})
	return receipt, err
}

// ReportCommandFailure reuses the frozen operation-failure family while
// keeping its persistence and foreign keys in the command domain.
func (s *Store) ReportCommandFailure(ctx context.Context, endpointID string, input protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	failureDigest, failureJSON, err := validatedProtocol(input)
	if s == nil || s.pool == nil || s.appender == nil || ctx == nil || err != nil {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	input, err = protocol.DecodeOperationFailureRequestV1(failureJSON)
	if err != nil {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	operationID, attemptID, endpoint, offerDigest, err := commandIngressCoordinates(endpointID, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.OperationFailureReceiptV1{}, err
	}
	journalDigest, err := decodeDigest(input.JournalDigest)
	if err != nil {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	var receipt protocol.OperationFailureReceiptV1
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := requireActiveDevice(ctx, tx, endpoint); err != nil {
			return err
		}
		storedOffer, state, current, err := lockCommandAttempt(ctx, tx, operationID, endpoint, attemptID)
		if err != nil {
			return err
		}
		if current != attemptID || !bytes.Equal(storedOffer, offerDigest) {
			return ErrUnauthorized
		}
		var storedFailureDigest, storedReceipt []byte
		err = tx.QueryRow(ctx, `SELECT failure_digest,receipt_json FROM command_failure_receipts WHERE invocation_id=$1 AND endpoint_id=$2`, operationID, endpoint).Scan(&storedFailureDigest, &storedReceipt)
		if err == nil {
			if !bytes.Equal(storedFailureDigest, failureDigest) {
				return ErrConflict
			}
			receipt, err = protocol.DecodeOperationFailureReceiptV1(storedReceipt)
			return err
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if state != "offered" {
			return ErrUnauthorized
		}
		if err := bindCommandJournalDigest(ctx, tx, attemptID, journalDigest); err != nil {
			return err
		}
		receipt = protocol.OperationFailureReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, JournalDigest: input.JournalDigest, Stage: input.Stage, FailureReason: input.FailureReason, TargetState: "failed", AcceptedAt: uint64(now.Unix())} // #nosec G115 -- the non-negative database time check above bounds the conversion.
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.DecodeOperationFailureReceiptV1(receiptJSON); err != nil {
			return ErrUnavailable
		}
		if _, err = tx.Exec(ctx, `INSERT INTO command_failure_receipts(invocation_id,endpoint_id,delivery_attempt_id,offer_digest,journal_digest,failure_digest,failure_json,receipt_json,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, operationID, endpoint, attemptID, offerDigest, journalDigest, failureDigest, failureJSON, receiptJSON, now); err != nil {
			return storeFault(err)
		}
		if _, err = tx.Exec(ctx, `UPDATE command_delivery_attempts SET state='completed' WHERE id=$1 AND state='offered'`, attemptID); err != nil {
			return storeFault(err)
		}
		if tag, err := tx.Exec(ctx, `UPDATE command_targets SET state='failed' WHERE invocation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3`, operationID, endpoint, attemptID); err != nil {
			return storeFault(err)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		disposition := audit.OperationTerminalFailed
		if input.FailureReason == "policy-changed" {
			disposition = audit.OperationTerminalPolicyChanged
		}
		entry, err := audit.NewOperationTargetTerminal(audit.Server(), operationID.String(), endpoint.String(), audit.OperationTargetFailed, disposition, now)
		if err != nil || s.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	return receipt, err
}

func commandIngressCoordinates(endpointID, operationID, deliveryAttemptID, encodedOfferDigest string) (uuid.UUID, uuid.UUID, uuid.UUID, []byte, error) {
	op, err := canonicalUUID(operationID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, nil, ErrInvalid
	}
	attempt, err := canonicalUUID(deliveryAttemptID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, nil, ErrInvalid
	}
	endpoint, err := canonicalUUID(endpointID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, nil, ErrUnauthorized
	}
	digest, err := decodeDigest(encodedOfferDigest)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, nil, ErrInvalid
	}
	return op, attempt, endpoint, digest, nil
}

func lockCommandAttempt(ctx context.Context, tx pgx.Tx, operationID, endpointID, attemptID uuid.UUID) ([]byte, string, uuid.UUID, error) {
	var offerDigest []byte
	var state string
	var current *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT attempt.offer_digest,attempt.state,target.current_delivery_attempt_id FROM command_delivery_attempts attempt JOIN command_targets target ON target.invocation_id=attempt.invocation_id AND target.endpoint_id=attempt.endpoint_id WHERE attempt.id=$1 AND attempt.invocation_id=$2 AND attempt.endpoint_id=$3 FOR UPDATE OF attempt,target`, attemptID, operationID, endpointID).Scan(&offerDigest, &state, &current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, "", uuid.Nil, ErrUnavailable
	}
	if err != nil || current == nil {
		return nil, "", uuid.Nil, ErrUnauthorized
	}
	return offerDigest, state, *current, nil
}

// requireActiveDevice repeats the route's device check in the writing
// transaction: revocation does not close a command attempt. It takes the device
// row first, as revocation does, so a status change and a writer wait for each
// other.
func requireActiveDevice(ctx context.Context, tx pgx.Tx, endpoint uuid.UUID) error {
	locked, err := devicedb.New(tx).LockActiveDeviceForReport(ctx, pgtype.UUID{Bytes: endpoint, Valid: true})
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !locked.Valid {
		return ErrUnauthorized
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

func bindCommandJournalDigest(ctx context.Context, tx pgx.Tx, attemptID uuid.UUID, digest []byte) error {
	var stored []byte
	if err := tx.QueryRow(ctx, `SELECT journal_digest FROM command_delivery_attempts WHERE id=$1 FOR UPDATE`, attemptID).Scan(&stored); errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	} else if err != nil {
		return ErrUnavailable
	}
	if len(stored) != 0 && !bytes.Equal(stored, digest) {
		return ErrConflict
	}
	if len(stored) == 0 {
		if _, err := tx.Exec(ctx, `UPDATE command_delivery_attempts SET journal_digest=$2 WHERE id=$1 AND journal_digest IS NULL`, attemptID, digest); err != nil {
			return storeFault(err)
		}
	}
	return nil
}
