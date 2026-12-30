package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/adoption"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func (service *Store) StoreOutputChunk(ctx context.Context, binding DeviceBinding, input protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	_, chunkJSON, err := validatedProtocol(input)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	input, err = protocol.DecodeOperationOutputChunkV1(chunkJSON)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err := parseIngress(binding, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrUnauthorized
	}
	payload, err := base64.RawURLEncoding.DecodeString(input.Payload)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	payloadDigest, err := decodeDigest(input.PayloadDigest)
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, ErrInvalid
	}
	var receipt protocol.OperationOutputChunkReceiptV1
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil || now.Unix() < 0 {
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
		var storedAttemptID string
		var storedOfferDigest, storedDigest, storedPayload, storedReceipt []byte
		err = tx.QueryRow(ctx, `SELECT delivery_attempt_id::text,offer_digest,payload_digest,payload,receipt_json
			FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2 AND ordinal=$3`, operationID, endpointID, input.Ordinal).Scan(&storedAttemptID, &storedOfferDigest, &storedDigest, &storedPayload, &storedReceipt)
		if err == nil {
			if storedAttemptID != input.DeliveryAttemptID || !bytes.Equal(storedOfferDigest, offerDigest) ||
				!bytes.Equal(storedDigest, payloadDigest) || !bytes.Equal(storedPayload, payload) {
				return ErrConflict
			}
			decoded, err := protocol.DecodeOperationOutputChunkReceiptV1(storedReceipt)
			if err != nil {
				return ErrUnavailable
			}
			receipt = decoded
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if target.state != TargetRunning || attempt.state != "running" {
			return ErrConflict
		}
		var next, total int64
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(ordinal)+1,0),COALESCE(sum(octet_length(payload)),0) FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&next, &total); err != nil {
			return ErrUnavailable
		}
		if next < 0 || total < 0 || uint64(next) != input.Ordinal {
			return ErrConflict
		}
		if uint64(total) > protocol.OperationOutputTotalBytes {
			return ErrUnavailable
		}
		if uint64(len(payload)) > protocol.OperationOutputTotalBytes-uint64(total) {
			return ErrInvalid
		}
		receipt = protocol.OperationOutputChunkReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputChunkReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, Ordinal: input.Ordinal, PayloadDigest: input.PayloadDigest, AcceptedAt: uint64(nowUnix)}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.BuildOperationBytesV1(receipt); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_output_chunks(operation_id,endpoint_id,delivery_attempt_id,offer_digest,ordinal,payload_digest,payload,chunk_json,receipt_json,accepted_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, operationID, endpointID, attemptID, offerDigest, input.Ordinal, payloadDigest, payload, chunkJSON, receiptJSON, now); err != nil {
			return storeFault(err)
		}
		return nil
	})
	if err != nil {
		return protocol.OperationOutputChunkReceiptV1{}, err
	}
	return receipt, nil
}

func (service *Store) AcceptResult(ctx context.Context, binding DeviceBinding, input protocol.OperationResultV1) (protocol.OperationResultReceiptV1, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	resultDigest, resultJSON, err := validatedProtocol(input)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	endpointID, keyID, sessionID, operationID, attemptID, offerDigest, err := parseIngress(binding, input.OperationID, input.DeliveryAttemptID, input.OfferDigest)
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
	manifestDigestValue, err := protocol.HashOperationV1(input.OutputManifest)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	manifestDigest := manifestDigestValue[:]
	manifestJSON, err := json.Marshal(input.OutputManifest)
	if err != nil {
		return protocol.OperationResultReceiptV1{}, ErrInvalid
	}
	var receipt protocol.OperationResultReceiptV1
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
		if target.currentAttemptID != attemptID || !bytes.Equal(attempt.offerDigest, offerDigest) {
			return ErrUnauthorized
		}
		// Target, key, session and attempt acquisition can all wait. Decide
		// session validity only after those waits, while authority stays locked.
		now, err = store.DatabaseNow(ctx, tx)
		nowUnix = now.Unix()
		if err != nil || nowUnix < 0 {
			return ErrUnavailable
		}
		if err := validateLockedDeviceSession(ctx, tx, endpointID, keyID, sessionID, now); err != nil {
			return err
		}
		var storedDigest, storedReceipt []byte
		err = tx.QueryRow(ctx, `SELECT result_digest,receipt_json FROM operation_result_receipts WHERE operation_id=$1 AND endpoint_id=$2`, operationID, endpointID).Scan(&storedDigest, &storedReceipt)
		if err == nil {
			if !bytes.Equal(storedDigest, resultDigest) {
				return ErrConflict
			}
			decoded, err := protocol.DecodeOperationResultReceiptV1(storedReceipt)
			if err != nil {
				return ErrUnavailable
			}
			receipt = decoded
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		running := target.state == TargetRunning && attempt.state == "running" && attempt.startedAt != nil
		prelaunch := (target.state == TargetOffered || target.state == TargetAcknowledged) &&
			(attempt.state == "offered" || attempt.state == "acknowledged") && attempt.startedAt == nil
		if !running && !prelaunch {
			return ErrConflict
		}
		if prelaunch && len(attempt.journalDigest) != 0 && !bytes.Equal(attempt.journalDigest, journalDigest) {
			return ErrConflict
		}
		rows, err := tx.Query(ctx, `SELECT chunk_json FROM operation_output_chunks WHERE operation_id=$1 AND endpoint_id=$2 ORDER BY ordinal`, operationID, endpointID)
		if err != nil {
			return ErrUnavailable
		}
		var chunks []protocol.OperationOutputChunkV1
		for rows.Next() {
			var raw []byte
			if rows.Scan(&raw) != nil {
				rows.Close()
				return ErrUnavailable
			}
			chunk, err := protocol.DecodeOperationOutputChunkV1(raw)
			if err != nil {
				rows.Close()
				return ErrUnavailable
			}
			chunks = append(chunks, chunk)
		}
		rows.Close()
		if rows.Err() != nil {
			return ErrUnavailable
		}
		if prelaunch && (len(chunks) != 0 || input.OutputManifest.Disposition != "not-captured" || len(input.OutputManifest.ChunkDigests) != 0 || input.OutputManifest.RedactedBytes != 0 || input.OutputManifest.Truncated) {
			return ErrConflict
		}
		if !protocol.VerifyOperationOutputManifestV1(input.OutputManifest, chunks, input.OperationID, input.DeliveryAttemptID, input.OfferDigest) {
			return ErrConflict
		}
		chunkDigestsJSON, err := json.Marshal(input.OutputManifest.ChunkDigests)
		if err != nil {
			return ErrUnavailable
		}
		aggregateDigest, err := decodeDigest(input.OutputManifest.AggregateDigest)
		if err != nil {
			return ErrInvalid
		}
		var reportRequest []byte
		var reportOperation, reportKind, reportIdentity, reportEnvelope, reportPre, reportPost, outcome string
		var reportAcceptedAt time.Time
		var revision int64
		err = tx.QueryRow(ctx, `SELECT request_digest,operation,target_kind,target_identity,effective_revision,authenticated_envelope_digest,pre_state_digest,COALESCE(post_state_digest,''),outcome,accepted_at FROM homebrew_containment_reports WHERE device_id=$1 AND execution_id=$2`, endpointID, operationID).Scan(&reportRequest, &reportOperation, &reportKind, &reportIdentity, &revision, &reportEnvelope, &reportPre, &reportPost, &outcome, &reportAcceptedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrConflict
		}
		if err != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(reportRequest, reportDigest) || reportOperation != string(bytes.TrimPrefix([]byte(target.commandKind), []byte("homebrew-"))) || reportKind != target.packageKind || reportIdentity != target.packageID || revision != target.policyRevision || reportEnvelope != encodeDigest(target.policyDigest) {
			return ErrConflict
		}
		if running && (reportAcceptedAt.Before(*attempt.startedAt) || reportPre != encodeDigest(attempt.preStateDigest)) {
			return ErrConflict
		}
		if prelaunch && (!prelaunchNoLaunchOutcome(outcome) || reportPost != "" || input.PostStateDigest != nil) {
			return ErrConflict
		}
		if input.PostStateDigest == nil {
			if reportPost != "" {
				return ErrConflict
			}
		} else if reportPost != *input.PostStateDigest {
			return ErrConflict
		}
		terminal := TargetFailed
		disposition := "failed"
		if running && (outcome == "executed-contained" || outcome == "executed-with-admitted-divergence") {
			terminal = TargetSucceeded
			disposition = "succeeded"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_output_manifests(operation_id,endpoint_id,delivery_attempt_id,offer_digest,manifest_digest,manifest_json,chunk_digests,aggregate_payload_digest,chunk_count,redacted_bytes,capture_disposition,truncated,accepted_at)VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10,$11,$12,$13)`, operationID, endpointID, attemptID, offerDigest, manifestDigest, manifestJSON, chunkDigestsJSON, aggregateDigest, len(input.OutputManifest.ChunkDigests), input.OutputManifest.RedactedBytes, input.OutputManifest.Disposition, input.OutputManifest.Truncated, now); err != nil {
			return storeFault(err)
		}
		receipt = protocol.OperationResultReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationResultReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: input.OperationID, DeliveryAttemptID: input.DeliveryAttemptID, OfferDigest: input.OfferDigest, ContainmentReportDigest: input.ContainmentReportDigest, OutputManifestDigest: protocol.EncodeOperationDigestV1(manifestDigestValue), TargetState: string(terminal), AcceptedAt: uint64(nowUnix)}
		receiptJSON, err := json.Marshal(receipt)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := protocol.BuildOperationBytesV1(receipt); err != nil {
			return ErrUnavailable
		}
		if _, err := tx.Exec(ctx, `INSERT INTO operation_result_receipts(operation_id,endpoint_id,delivery_attempt_id,offer_digest,result_digest,result_json,receipt_json,journal_digest,post_state_digest,manifest_digest,containment_report_digest,terminal_state,terminal_disposition,accepted_at)VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, operationID, endpointID, attemptID, offerDigest, resultDigest, resultJSON, receiptJSON, journalDigest, postDigest, manifestDigest, reportDigest, terminal, disposition, now); err != nil {
			return storeFault(err)
		}
		if terminal == TargetSucceeded {
			if err := adoption.CaptureOperationResult(ctx, tx, endpointID, operationID); err != nil {
				return ErrUnavailable
			}
		}
		attemptStates := []string{"running"}
		targetStates := []string{"running"}
		if prelaunch {
			attemptStates = []string{"offered", "acknowledged"}
			targetStates = []string{"offered", "acknowledged"}
		}
		command, err := tx.Exec(ctx, `UPDATE operation_delivery_attempts SET state='completed',terminal_at=$2,terminal_disposition=$3 WHERE id=$1 AND state = ANY($4)`, attemptID, now, disposition, attemptStates)
		if err != nil {
			return storeFault(err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		command, err = tx.Exec(ctx, `UPDATE operation_targets SET state=$4,terminal_at=$3,terminal_disposition=$5 WHERE operation_id=$1 AND endpoint_id=$2 AND state = ANY($6)`, operationID, endpointID, now, terminal, disposition, targetStates)
		if err != nil {
			return storeFault(err)
		}
		if command.RowsAffected() != 1 {
			return ErrConflict
		}
		state := audit.OperationTargetFailed
		terminalDisposition := audit.OperationTerminalFailed
		if terminal == TargetSucceeded {
			state = audit.OperationTargetSucceeded
			terminalDisposition = audit.OperationTerminalSucceeded
		}
		entry, err := audit.NewOperationTargetTerminal(audit.Server(), operationID.String(), endpointID.String(), state, terminalDisposition, now)
		if err != nil || service.appender.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		return protocol.OperationResultReceiptV1{}, err
	}
	return receipt, nil
}

func prelaunchNoLaunchOutcome(outcome string) bool {
	switch outcome {
	case "policy-unavailable-or-corrupt", "target-denied", "prediction-unavailable-or-ambiguous", "predicted-member-denied", "pre-state-changed":
		return true
	default:
		return false
	}
}
