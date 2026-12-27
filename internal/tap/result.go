package tap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// AcceptResult persists the existing operation-result family for one reserved
// tap offer. Endpoint identity, active key/session, offer, selected policy, tap
// identity, and durable containment evidence are all rechecked in one
// transaction before the receipt is generated.
func (store *Store) AcceptResult(ctx context.Context, binding DeviceBinding, input protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
	if store == nil || store.pool == nil || store.audit == nil || ctx == nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	resultDigest, resultJSON, err := validatedResult(input)
	if err != nil || !notCapturedManifest(input.OutputManifest) {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err := parseResultIngress(binding, input)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrUnauthorized
	}
	journalDigest, err := decodeDigest(input.JournalDigest)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	reportDigest, err := decodeDigest(input.ContainmentReportDigest)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	var postDigest []byte
	if input.PostStateDigest != nil {
		postDigest, err = decodeDigest(*input.PostStateDigest)
		if err != nil {
			return protocol.OperationResultReceiptV1{}, ErrInvalid
		}
	}
	manifestDigest, err := protocol.HashOperationV1(input.OutputManifest)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}

	var receipt protocol.OperationResultReceiptV1
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		if err := lockDeviceAuthority(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
			return err
		}
		var targetState, tapName string
		var storedPolicyDigest []byte
		var activeKeyID uuid.UUID
		var currentAttempt *uuid.UUID
		var policyRevision int64
		if err := tx.QueryRow(ctx, `SELECT target.state,target.active_key_id,target.current_delivery_attempt_id,target.policy_effective_revision,target.policy_envelope_digest,operation.tap_name
			FROM tap_operation_targets target JOIN tap_operations operation ON operation.id=target.operation_id
			WHERE target.operation_id=$1 AND target.endpoint_id=$2 FOR UPDATE OF target`, operationID, endpointID).Scan(&targetState, &activeKeyID, &currentAttempt, &policyRevision, &storedPolicyDigest, &tapName); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if activeKeyID != keyID {
			return ErrUnauthorized
		}
		var attemptState string
		var storedOfferDigest []byte
		var leaseExpires time.Time
		if err := tx.QueryRow(ctx, `SELECT state,offer_digest,lease_expires_at FROM tap_operation_delivery_attempts WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3 FOR UPDATE`, attemptID, operationID, endpointID).Scan(&attemptState, &storedOfferDigest, &leaseExpires); errors.Is(err, pgx.ErrNoRows) {
			return ErrUnauthorized
		} else if err != nil {
			return ErrUnavailable
		}
		if currentAttempt == nil || *currentAttempt != attemptID || !bytes.Equal(storedOfferDigest, offerDigest) {
			return ErrUnauthorized
		}
		var storedResultDigest, storedReceiptJSON []byte
		err = tx.QueryRow(ctx, `SELECT result_digest,receipt_json FROM tap_operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&storedResultDigest, &storedReceiptJSON)
		if err == nil {
			if !bytes.Equal(storedResultDigest, resultDigest) {
				return ErrConflict
			}
			decoded, err := protocol.DecodeOperationResultReceiptV1(storedReceiptJSON)
			if err != nil {
				return ErrUnavailable
			}
			receipt = decoded
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if targetState != "running" || attemptState != "running" {
			return ErrConflict
		}
		var startJournalDigest, startPreStateDigest, startPlanDigest []byte
		var startedAt time.Time
		if err := tx.QueryRow(ctx, `SELECT journal_digest,pre_state_digest,plan_digest,started_at FROM tap_operation_starts WHERE delivery_attempt_id=$1`, attemptID).Scan(&startJournalDigest, &startPreStateDigest, &startPlanDigest, &startedAt); errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		} else if err != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(journalDigest, startJournalDigest) {
			return ErrConflict
		}

		var reportRequest []byte
		var reportOperation, reportKind, reportIdentity, reportEnvelope, reportPlan, reportPre, reportPost, outcome string
		var reportRevision int64
		var reportAcceptedAt time.Time
		err = tx.QueryRow(ctx, `SELECT request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,plan_digest,pre_state_digest,COALESCE(post_state_digest,''),outcome,accepted_at
			FROM homebrew_containment_reports WHERE device_id=$1 AND execution_id=$2`, endpointID, operationID).Scan(&reportRequest, &reportOperation, &reportKind, &reportIdentity, &reportRevision, &reportEnvelope, &reportPlan, &reportPre, &reportPost, &outcome, &reportAcceptedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(reportRequest, reportDigest) || reportOperation != "tap-add" || reportKind != "tap" || reportIdentity != tapName || reportRevision != policyRevision || len(storedPolicyDigest) != sha256.Size || reportEnvelope != encodeDigest(storedPolicyDigest) || reportPlan != encodeDigest(startPlanDigest) || reportPre != encodeDigest(startPreStateDigest) || !reportAcceptedAt.After(startedAt) {
			return ErrConflict
		}
		terminal := "failed"
		if outcome == "executed-contained" || outcome == "executed-with-admitted-divergence" {
			terminal = "succeeded"
			if input.PostStateDigest == nil || reportPost != *input.PostStateDigest {
				return ErrConflict
			}
		} else if (input.PostStateDigest == nil) != (reportPost == "") || input.PostStateDigest != nil && reportPost != *input.PostStateDigest {
			return ErrConflict
		}
		receipt = protocol.OperationResultReceiptV1{
			OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
			OperationID:     input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest,
			ContainmentReportDigest: input.ContainmentReportDigest, OutputManifestDigest: protocol.EncodeOperationDigestV1(manifestDigest),
			TargetState: terminal, AcceptedAt: uint64(now.Unix()), // #nosec G115 -- checked nonnegative above.
		}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.DecodeOperationResultReceiptV1(receiptJSON); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO tap_operation_result_receipts(operation_id,endpoint_id,delivery_attempt_id,offer_digest,result_digest,result_json,receipt_json,journal_digest,post_state_digest,manifest_digest,containment_report_digest,terminal_state,terminal_disposition,accepted_at)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12,$13)`, operationID, endpointID, attemptID, offerDigest, resultDigest, resultJSON, receiptJSON, journalDigest, postDigest, manifestDigest[:], reportDigest, terminal, now); err != nil {
			return storeFault(err)
		}
		if tag, err := tx.Exec(ctx, `UPDATE tap_operation_delivery_attempts SET state='completed',completed_at=$2 WHERE id=$1 AND state='running'`, attemptID, now); err != nil {
			return storeFault(err)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if tag, err := tx.Exec(ctx, `UPDATE tap_operation_targets SET state=$3,terminal_at=$4,terminal_disposition=$3 WHERE operation_id=$1 AND endpoint_id=$2 AND state='running'`, operationID, endpointID, terminal, now); err != nil {
			return storeFault(err)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if err := store.audit.RecordTargetTerminal(ctx, tx, operationID.String(), endpointID.String(), terminal, now); err != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return protocol.OperationResultReceiptV1{}, err
	}
	return receipt, nil
}

func validatedResult(input protocol.OperationResultV1) ([]byte, []byte, error) {
	raw, err := json.Marshal(input)
	if err != nil {
		return nil, nil, err
	}
	decoded, err := protocol.DecodeOperationResultV1(raw)
	if err != nil || decoded.OperationID != input.OperationID {
		return nil, nil, ErrInvalid
	}
	digest, err := protocol.HashOperationV1(decoded)
	if err != nil {
		return nil, nil, err
	}
	return digest[:], raw, nil
}

func notCapturedManifest(value protocol.OperationOutputManifestV1) bool {
	empty := sha256.Sum256(nil)
	return value.Disposition == "not-captured" && len(value.ChunkDigests) == 0 && value.AggregateDigest == encodeDigest(empty[:]) && value.RedactedBytes == 0 && !value.Truncated
}

func parseResultIngress(binding DeviceBinding, input protocol.OperationResultV1) (uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, []byte, error) {
	endpointID, err := canonicalUUID(binding.EndpointID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	keyID, err := canonicalUUID(binding.KeyID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	sessionID, err := canonicalUUID(binding.SessionID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	operationID, err := canonicalUUID(input.OperationID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	attemptID, err := canonicalUUID(input.DeliveryAttemptID)
	if err != nil {
		return uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, uuid.Nil, nil, err
	}
	offerDigest, err := decodeDigest(input.OfferDigest)
	return endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err
}

// lockDeviceAuthority locks the endpoint, device key and session in the
// documented lock order (endpoint -> key -> session), matching
// deviceauthority.ResolveActiveSession so tap ingress cannot invert against
// policy fetch or other device paths.
func lockDeviceAuthority(ctx context.Context, tx pgx.Tx, endpointID, keyID, sessionID uuid.UUID, now time.Time) error {
	var endpointStatus string
	if err := tx.QueryRow(ctx, `SELECT status FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpointID).Scan(&endpointStatus); errors.Is(err, pgx.ErrNoRows) || err == nil && endpointStatus != "active" {
		return ErrUnauthorized
	} else if err != nil {
		return ErrUnavailable
	}
	var keyStatus string
	if err := tx.QueryRow(ctx, `SELECT status FROM device_keys WHERE device_id=$1 AND id=$2 FOR UPDATE`, endpointID, keyID).Scan(&keyStatus); errors.Is(err, pgx.ErrNoRows) || err == nil && keyStatus != "active" {
		return ErrUnauthorized
	} else if err != nil {
		return ErrUnavailable
	}
	var sessionStatus string
	var idle, absolute time.Time
	if err := tx.QueryRow(ctx, `SELECT status,idle_expires_at,absolute_expires_at FROM device_sessions WHERE id=$1 AND device_id=$2 AND key_id=$3 FOR UPDATE`, sessionID, endpointID, keyID).Scan(&sessionStatus, &idle, &absolute); errors.Is(err, pgx.ErrNoRows) || err == nil && (sessionStatus != "active" || !idle.After(now) || !absolute.After(now)) {
		return ErrUnauthorized
	} else if err != nil {
		return ErrUnavailable
	}
	return nil
}
