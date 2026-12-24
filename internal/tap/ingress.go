package tap

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	policyservice "github.com/m7kni/brewmdm-control-plane/internal/policy"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func tapRequest(value any) ([]byte, []byte, error) {
	d, e := protocol.HashOperationV1(value)
	if e != nil {
		return nil, nil, e
	}
	raw, e := json.Marshal(value)
	return d[:], raw, e
}
func tapIngress(binding DeviceBinding, operation, attempt, offer string) (uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID, []byte, error) {
	return parseResultIngress(binding, protocol.OperationResultV1{OperationID: operation, DeliveryAttemptID: attempt, OfferDigest: offer})
}

// tapCustodyDigest binds the immutable per-attempt custody root to the exact
// stored offer bytes. It deliberately does not include mutable journal state.
func tapCustodyDigest(attempt uuid.UUID, offer []byte) []byte {
	frames := [][]byte{[]byte("brewmdm.tap-attempt-custody"), {1}, []byte(attempt.String()), offer}
	hash := sha256.New()
	for _, frame := range frames {
		if len(frame) > math.MaxUint16 {
			return nil
		}
		var length [2]byte
		binary.BigEndian.PutUint16(length[:], uint16(len(frame))) //nolint:gosec // guarded by the MaxUint16 check above
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(frame)
	}
	return hash.Sum(nil)
}

func (s *Store) Acknowledge(ctx context.Context, binding DeviceBinding, in protocol.OperationAcknowledgementRequestV1) (protocol.OperationAcknowledgementReceiptV1, error) {
	d, raw, e := tapRequest(in)
	if s == nil || s.pool == nil || s.audit == nil || ctx == nil || e != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrInvalid
	}
	ep, key, sid, op, attempt, offer, e := tapIngress(binding, in.OperationID, in.DeliveryAttemptID, in.OfferDigest)
	if e != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrUnauthorized
	}
	journal, e := decodeDigest(in.JournalDigest)
	if e != nil {
		return protocol.OperationAcknowledgementReceiptV1{}, ErrInvalid
	}
	var out protocol.OperationAcknowledgementReceiptV1
	e = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, e := storepkg.DatabaseNow(ctx, tx)
		if e != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		var targetState, attemptState string
		var active uuid.UUID
		var current *uuid.UUID
		var storedOffer []byte
		if e = tx.QueryRow(ctx, `SELECT state,active_key_id,current_delivery_attempt_id FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2 FOR UPDATE`, op, ep).Scan(&targetState, &active, &current); errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return ErrUnavailable
		}
		if active != key {
			return ErrUnauthorized
		}
		if e = lockDeviceAuthority(ctx, tx, ep, key, sid, now); e != nil {
			return e
		}
		if current == nil || *current != attempt {
			return ErrUnauthorized
		}
		if e = tx.QueryRow(ctx, `SELECT state,offer_digest FROM tap_operation_delivery_attempts WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3 FOR UPDATE`, attempt, op, ep).Scan(&attemptState, &storedOffer); errors.Is(e, pgx.ErrNoRows) {
			return ErrUnauthorized
		} else if e != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(storedOffer, offer) {
			return ErrUnauthorized
		}
		var sd, sr []byte
		e = tx.QueryRow(ctx, `SELECT request_digest,receipt_json FROM tap_operation_acknowledgements WHERE delivery_attempt_id=$1`, attempt).Scan(&sd, &sr)
		if e == nil {
			if !bytes.Equal(sd, d) {
				return ErrConflict
			}
			out, e = protocol.DecodeOperationAcknowledgementReceiptV1(sr)
			if e != nil {
				return ErrUnavailable
			}
			return nil
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if targetState != "offered" || attemptState != "offered" {
			return ErrConflict
		}
		out = protocol.OperationAcknowledgementReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationAcknowledgementReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: in.OperationID, DeliveryAttemptID: in.DeliveryAttemptID, OfferDigest: in.OfferDigest, JournalDigest: in.JournalDigest, State: "acknowledged", AcceptedAt: uint64(now.Unix())} //nolint:gosec // negative Unix values are rejected above
		receipt, e := json.Marshal(out)
		if e != nil {
			return ErrUnavailable
		}
		if _, e = protocol.DecodeOperationAcknowledgementReceiptV1(receipt); e != nil {
			return ErrUnavailable
		}
		if _, e = tx.Exec(ctx, `INSERT INTO tap_operation_acknowledgements(delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,journal_digest,acknowledged_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, attempt, op, ep, offer, d, raw, receipt, journal, now); e != nil {
			return storeFault(e)
		}
		if tag, e := tx.Exec(ctx, `UPDATE tap_operation_delivery_attempts SET state='acknowledged' WHERE id=$1 AND state='offered'`, attempt); e != nil {
			return storeFault(e)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if tag, e := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='acknowledged' WHERE operation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3 AND state='offered'`, op, ep, attempt); e != nil {
			return storeFault(e)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	return out, e
}

func (s *Store) Start(ctx context.Context, b DeviceBinding, in protocol.OperationStartRequestV1) (protocol.OperationStartReceiptV1, error) {
	d, raw, e := tapRequest(in)
	if s == nil || s.pool == nil || s.audit == nil || ctx == nil || e != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	ep, key, sid, op, attempt, offer, e := tapIngress(b, in.OperationID, in.DeliveryAttemptID, in.OfferDigest)
	if e != nil {
		return protocol.OperationStartReceiptV1{}, ErrUnauthorized
	}
	journal, e := decodeDigest(in.JournalDigest)
	if e != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	pre, e := decodeDigest(in.PreStateDigest)
	if e != nil {
		return protocol.OperationStartReceiptV1{}, ErrInvalid
	}
	var out protocol.OperationStartReceiptV1
	e = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, e := storepkg.DatabaseNow(ctx, tx)
		if e != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		// policy_state comes before the target, device key, session and endpoint
		// rows, as in the policy fetch, operation start and tap creation; taking
		// it after them deadlocks with a fetch for the same device (#1417).
		var policySingleton bool
		if e = tx.QueryRow(ctx, `SELECT singleton FROM policy_state WHERE singleton FOR UPDATE`).Scan(&policySingleton); e != nil || !policySingleton {
			return ErrUnavailable
		}
		var ts, as string
		var active uuid.UUID
		var current *uuid.UUID
		var so []byte
		var authorityVersion, policyRevision int64
		var policyDigest []byte
		var tapName string
		if e = tx.QueryRow(ctx, `SELECT target.state,target.active_key_id,target.current_delivery_attempt_id,target.authority_version,target.policy_effective_revision,target.policy_envelope_digest,operation.tap_name FROM tap_operation_targets target JOIN tap_operations operation ON operation.id=target.operation_id WHERE target.operation_id=$1 AND target.endpoint_id=$2 FOR UPDATE OF target`, op, ep).Scan(&ts, &active, &current, &authorityVersion, &policyRevision, &policyDigest, &tapName); errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return ErrUnavailable
		}
		if active != key {
			return ErrUnauthorized
		}
		if e = lockDeviceAuthority(ctx, tx, ep, key, sid, now); e != nil {
			return e
		}
		if current == nil || *current != attempt {
			return ErrUnauthorized
		}
		if e = tx.QueryRow(ctx, `SELECT state,offer_digest FROM tap_operation_delivery_attempts WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3 FOR UPDATE`, attempt, op, ep).Scan(&as, &so); errors.Is(e, pgx.ErrNoRows) {
			return ErrUnauthorized
		} else if e != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(so, offer) {
			return ErrUnauthorized
		}
		var acknowledgedJournal []byte
		if e = tx.QueryRow(ctx, `SELECT journal_digest FROM tap_operation_acknowledgements WHERE delivery_attempt_id=$1`, attempt).Scan(&acknowledgedJournal); errors.Is(e, pgx.ErrNoRows) {
			return ErrConflict
		} else if e != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(journal, acknowledgedJournal) {
			return ErrConflict
		}
		var sd, sr []byte
		e = tx.QueryRow(ctx, `SELECT request_digest,receipt_json FROM tap_operation_starts WHERE delivery_attempt_id=$1`, attempt).Scan(&sd, &sr)
		if e == nil {
			if !bytes.Equal(sd, d) {
				return ErrConflict
			}
			out, e = protocol.DecodeOperationStartReceiptV1(sr)
			if e != nil {
				return ErrUnavailable
			}
			return nil
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if ts != "acknowledged" || as != "acknowledged" {
			return ErrConflict
		}
		if e = recheckCurrentStartAuthorityAndPolicy(ctx, tx, ep, key, active, authorityVersion, policyRevision, policyDigest); e != nil {
			return e
		}
		planBytes, e := protocol.BuildHomebrewDependencyPlanBytesV3(protocol.HomebrewPolicyOperationV1TapAdd, protocol.HomebrewDependencyPlanTargetV1{Kind: protocol.HomebrewDependencyPlanTargetKindV1Tap, Identity: tapName}, nil)
		if e != nil {
			return ErrUnavailable
		}
		planDigest := sha256.Sum256(planBytes)
		inputPolicyDigest, decodeErr := decodeDigest(in.PolicyIdentity.AuthenticatedEnvelopeDigest)
		if decodeErr != nil || in.PolicyIdentity.EffectiveRevision > math.MaxInt64 || int64(in.PolicyIdentity.EffectiveRevision) != policyRevision || !bytes.Equal(inputPolicyDigest, policyDigest) {
			return ErrConflict
		}
		out = protocol.OperationStartReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationStartReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: in.OperationID, DeliveryAttemptID: in.DeliveryAttemptID, OfferDigest: in.OfferDigest, State: "running", PolicyIdentity: in.PolicyIdentity, AcceptedAt: uint64(now.Unix())} //nolint:gosec // negative Unix values are rejected above
		receipt, e := json.Marshal(out)
		if e != nil {
			return ErrUnavailable
		}
		if _, e = protocol.DecodeOperationStartReceiptV1(receipt); e != nil {
			return ErrUnavailable
		}
		if _, e = tx.Exec(ctx, `INSERT INTO tap_operation_starts(delivery_attempt_id,operation_id,endpoint_id,offer_digest,request_digest,request_json,receipt_json,journal_digest,pre_state_digest,plan_digest,started_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, attempt, op, ep, offer, d, raw, receipt, journal, pre, planDigest[:], now); e != nil {
			return storeFault(e)
		}
		if tag, e := tx.Exec(ctx, `UPDATE tap_operation_delivery_attempts SET state='running' WHERE id=$1 AND state='acknowledged'`, attempt); e != nil {
			return storeFault(e)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if tag, e := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='running' WHERE operation_id=$1 AND endpoint_id=$2 AND current_delivery_attempt_id=$3 AND state='acknowledged'`, op, ep, attempt); e != nil {
			return storeFault(e)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		return nil
	})
	return out, e
}

func (s *Store) AcceptFailure(ctx context.Context, b DeviceBinding, in protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error) {
	d, raw, e := tapRequest(in)
	if s == nil || s.pool == nil || s.audit == nil || ctx == nil || e != nil || in.FailedAt > math.MaxInt64 {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	ep, key, sid, op, attempt, offer, e := tapIngress(b, in.OperationID, in.DeliveryAttemptID, in.OfferDigest)
	if e != nil {
		return protocol.OperationFailureReceiptV1{}, ErrUnauthorized
	}
	journal, e := decodeDigest(in.JournalDigest)
	if e != nil {
		return protocol.OperationFailureReceiptV1{}, ErrInvalid
	}
	var out protocol.OperationFailureReceiptV1
	e = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, e := storepkg.DatabaseNow(ctx, tx)
		if e != nil || now.Unix() < 0 {
			return ErrUnavailable
		}
		var ts, as string
		var active uuid.UUID
		var current *uuid.UUID
		var so, exactOffer []byte
		if e = tx.QueryRow(ctx, `SELECT state,active_key_id,current_delivery_attempt_id FROM tap_operation_targets WHERE operation_id=$1 AND endpoint_id=$2 FOR UPDATE`, op, ep).Scan(&ts, &active, &current); errors.Is(e, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if e != nil {
			return ErrUnavailable
		}
		if active != key {
			return ErrUnauthorized
		}
		if e = lockDeviceAuthority(ctx, tx, ep, key, sid, now); e != nil {
			return e
		}
		if current == nil || *current != attempt {
			return ErrUnauthorized
		}
		if e = tx.QueryRow(ctx, `SELECT state,offer_digest,offer_json FROM tap_operation_delivery_attempts WHERE id=$1 AND operation_id=$2 AND endpoint_id=$3 FOR UPDATE`, attempt, op, ep).Scan(&as, &so, &exactOffer); errors.Is(e, pgx.ErrNoRows) {
			return ErrUnauthorized
		} else if e != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(so, offer) {
			return ErrUnauthorized
		}
		var sd, sr []byte
		e = tx.QueryRow(ctx, `SELECT failure_digest,receipt_json FROM tap_operation_failure_receipts WHERE operation_id=$1 AND endpoint_id=$2`, op, ep).Scan(&sd, &sr)
		if e == nil {
			if !bytes.Equal(sd, d) {
				return ErrConflict
			}
			out, e = protocol.DecodeOperationFailureReceiptV1(sr)
			if e != nil {
				return ErrUnavailable
			}
			return nil
		}
		if !errors.Is(e, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if (in.Stage == "prelaunch" && (ts != "offered" && ts != "acknowledged")) || (in.Stage == "post-start" && ts != "running") {
			return ErrConflict
		}
		var boundJournal []byte
		if in.Stage == "prelaunch" {
			if ts == "offered" {
				boundJournal = tapCustodyDigest(attempt, exactOffer)
				e = nil
			} else {
				e = tx.QueryRow(ctx, `SELECT journal_digest FROM tap_operation_acknowledgements WHERE delivery_attempt_id=$1`, attempt).Scan(&boundJournal)
			}
		} else {
			e = tx.QueryRow(ctx, `SELECT journal_digest FROM tap_operation_starts WHERE delivery_attempt_id=$1`, attempt).Scan(&boundJournal)
		}
		if errors.Is(e, pgx.ErrNoRows) {
			return ErrConflict
		}
		if e != nil {
			return ErrUnavailable
		}
		if !bytes.Equal(journal, boundJournal) {
			return ErrConflict
		}
		out = protocol.OperationFailureReceiptV1{OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationFailureReceiptV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion}, OperationID: in.OperationID, DeliveryAttemptID: in.DeliveryAttemptID, OfferDigest: in.OfferDigest, JournalDigest: in.JournalDigest, Stage: in.Stage, FailureReason: in.FailureReason, TargetState: "failed", AcceptedAt: uint64(now.Unix())} //nolint:gosec // negative Unix values are rejected above
		receipt, e := json.Marshal(out)
		if e != nil {
			return ErrUnavailable
		}
		if _, e = protocol.DecodeOperationFailureReceiptV1(receipt); e != nil {
			return ErrUnavailable
		}
		if _, e = tx.Exec(ctx, `INSERT INTO tap_operation_failure_receipts(operation_id,endpoint_id,delivery_attempt_id,offer_digest,failure_digest,failure_json,receipt_json,journal_digest,stage,failure_reason,failed_at,accepted_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,to_timestamp($11),$12)`, op, ep, attempt, offer, d, raw, receipt, journal, in.Stage, in.FailureReason, int64(in.FailedAt), now); e != nil { //nolint:gosec // FailedAt is bounded by MaxInt64 before opening the transaction
			return storeFault(e)
		}
		if tag, e := tx.Exec(ctx, `UPDATE tap_operation_delivery_attempts SET state='completed',completed_at=$2 WHERE id=$1 AND state IN ('offered','acknowledged','running')`, attempt, now); e != nil {
			return storeFault(e)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if tag, e := tx.Exec(ctx, `UPDATE tap_operation_targets SET state='failed',terminal_at=$3,terminal_disposition='failed' WHERE operation_id=$1 AND endpoint_id=$2 AND state IN ('offered','acknowledged','running')`, op, ep, now); e != nil {
			return storeFault(e)
		} else if tag.RowsAffected() != 1 {
			return ErrConflict
		}
		if e = s.audit.RecordTargetTerminal(ctx, tx, op.String(), ep.String(), "failed", now); e != nil {
			return ErrUnavailable
		}
		return nil
	})
	return out, e
}

func recheckCurrentStartAuthorityAndPolicy(ctx context.Context, tx pgx.Tx, endpointID, keyID, offeredKeyID uuid.UUID, offeredAuthorityVersion, offeredPolicyRevision int64, offeredPolicyDigest []byte) error {
	var endpointStatus string
	var authorityVersion int64
	if err := tx.QueryRow(ctx, `SELECT status,authority_version FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpointID).Scan(&endpointStatus, &authorityVersion); errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	} else if err != nil {
		return ErrUnavailable
	}
	if endpointStatus != "active" || authorityVersion <= 0 || authorityVersion != offeredAuthorityVersion || keyID != offeredKeyID {
		return ErrConflict
	}
	selected, err := policyservice.LockSelectedCoordinates(ctx, tx, endpointID)
	if err != nil {
		return ErrUnavailable
	}
	var currentRevision int64
	var currentDigest []byte
	err = tx.QueryRow(ctx, `SELECT effective_revision,authenticated_envelope_digest FROM policy_effective_bundles WHERE device_id=$1 AND baseline_revision=$2 AND signing_epoch=$3 ORDER BY effective_revision DESC LIMIT 1`, endpointID, selected.BaselineRevision, selected.SigningEpoch).Scan(&currentRevision, &currentDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrConflict
	}
	if err != nil {
		return ErrUnavailable
	}
	if currentRevision != offeredPolicyRevision || !bytes.Equal(currentDigest, offeredPolicyDigest) {
		return ErrConflict
	}
	return nil
}
