// Package policyack persists endpoint-reported policy application outcomes.
package policyack

import (
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	ack "github.com/m7kni/brewmdm-protocol/go/policyapplicationacknowledgement"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/setupbinding"
	"github.com/m7kni/brewmdm-control-plane/internal/policyevidence"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput       = errors.New("invalid policy application acknowledgement")
	ErrUnauthorized       = errors.New("policy application acknowledgement unauthorized")
	ErrUndelivered        = errors.New("policy application acknowledgement revision was not delivered")
	ErrConflict           = errors.New("policy application acknowledgement idempotency conflict")
	ErrDeliveryNotCurrent = errors.New("policy delivery is not current")
	ErrUnavailable        = errors.New("policy application acknowledgement unavailable")
)

type Result struct {
	Status     string
	ReceivedAt time.Time
}

type Service struct {
	pool           *pgxpool.Pool
	replayCapacity int
}

func NewService(pool *pgxpool.Pool) *Service {
	return &Service{pool: pool, replayCapacity: policyevidence.LimitsV1().ApplicationReplaysPerDevice}
}

func (s *Service) Accept(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (Result, error) {
	return s.AcceptDelivery(ctx, token, raw, nil)
}

// AcceptDelivery accepts the exact closed V1 report with optional delivery
// metadata. The ID never grants authority or changes the V1 wire body.
func (s *Service) AcceptDelivery(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte, deliveryID *uuid.UUID) (Result, error) {
	if s == nil || s.pool == nil || ctx == nil || len(token) != sha256.Size {
		return Result{}, ErrUnavailable
	}
	var delivery pgtype.UUID
	if deliveryID != nil {
		if *deliveryID == uuid.Nil {
			return Result{}, ErrInvalidInput
		}
		delivery = pgtype.UUID{Bytes: *deliveryID, Valid: true}
	}
	v, err := ack.DecodeV1(raw)
	if err != nil || v.EffectiveRevision == 0 {
		return Result{}, ErrInvalidInput
	}
	if v.EffectiveRevision > math.MaxInt64 {
		return Result{}, ErrInvalidInput
	}
	effectiveRevision := int64(v.EffectiveRevision)
	id, err := canonicalid.Read(v.AcknowledgementID)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	occurred, err := time.Parse(time.RFC3339, v.OccurredAt)
	if err != nil {
		return Result{}, ErrInvalidInput
	}
	var result Result
	var refused error
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		authority, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		endpointID, err := canonicalid.Read(authority.DeviceID)
		if err != nil {
			return ErrUnavailable
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// Serialize same-ID retries before testing its immutable content. A hash
		// collision only serializes unrelated reports; it cannot alter either.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1::text))`, id); err != nil {
			return ErrUnavailable
		}
		digest, err := replayDigest(endpointID, effectiveRevision, string(v.Outcome), v.Reason, v.OccurredAt, delivery)
		if err != nil {
			return ErrUnavailable
		}
		// Use one snapshot across both windows. A full receipt can predate
		// the upgrade or remain pinned after its compact record expires.
		var same bool
		var received time.Time
		err = tx.QueryRow(ctx, `SELECT received_at, endpoint_id=$2 AND content_digest=$3
			FROM policy_application_replays WHERE acknowledgement_id=$1
			UNION ALL
			SELECT received_at, endpoint_id=$2 AND effective_revision=$4 AND outcome=$5
				AND reason IS NOT DISTINCT FROM $6 AND occurred_at_wire=$7 AND policy_delivery_id IS NOT DISTINCT FROM $8
			FROM policy_application_acknowledgements WHERE acknowledgement_id=$1 LIMIT 1`,
			id, endpointID, digest, effectiveRevision, string(v.Outcome), v.Reason, v.OccurredAt, delivery).Scan(&received, &same)
		if err == nil {
			if same {
				result = Result{Status: "replayed", ReceivedAt: received}
				return nil
			}
			if auditErr := recordRefusal(ctx, tx, endpointID, id, effectiveRevision, "conflicting-idempotency-reuse", now); auditErr != nil {
				return ErrUnavailable
			}
			refused = ErrConflict
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var deliveredFor setupbinding.Binding
		err = tx.QueryRow(ctx, `SELECT setup_enrolment_id,setup_authentication_generation
 FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=$2`, endpointID, effectiveRevision).Scan(&deliveredFor.Enrolment, &deliveredFor.Generation)
		if errors.Is(err, pgx.ErrNoRows) {
			if auditErr := recordRefusal(ctx, tx, endpointID, id, effectiveRevision, "undelivered-revision", now); auditErr != nil {
				return ErrUnavailable
			}
			refused = ErrUndelivered
			if delivery.Valid {
				refused = ErrDeliveryNotCurrent
			}
			return nil
		}
		if err != nil {
			return ErrUnavailable
		}
		var binding setupbinding.Binding
		endpointUUID := pgtype.UUID{Bytes: endpointID, Valid: true}
		if delivery.Valid {
			if err := checkScopedDelivery(ctx, tx, endpointUUID, effectiveRevision, delivery); err != nil {
				return err
			}
		} else if deliveredFor.Enrolment.Valid && string(v.Outcome) == "applied" {
			current, err := setupbinding.Current(ctx, tx, endpointUUID)
			if err != nil {
				return ErrUnavailable
			}
			if current == deliveredFor {
				binding = current
			}
		}
		if err := rememberReplay(ctx, tx, endpointID, id, digest, now, s.replayCapacity); err != nil {
			return ErrUnavailable
		}
		_, err = tx.Exec(ctx, `INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at,setup_enrolment_id,setup_authentication_generation,policy_delivery_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, endpointID, effectiveRevision, string(v.Outcome), v.Reason, v.OccurredAt, occurred, now, binding.Enrolment, binding.Generation, delivery)
		if err != nil {
			return ErrUnavailable
		}
		if err := retainReceipts(ctx, tx, endpointID, id, policyevidence.LimitsV1().ApplicationReceiptsPerDevice); err != nil {
			return ErrUnavailable
		}
		result = Result{Status: "committed", ReceivedAt: now}
		return nil
	})
	if err == nil && refused != nil {
		return Result{}, refused
	}
	return result, err
}

// The endpoint lock held by the caller serializes writes and eviction. The
// three reserved receipts share the ordinary cap: the new receipt, the latest
// delivery's projected outcome, and the first success read by setup progress.
func retainReceipts(ctx context.Context, tx pgx.Tx, device, id uuid.UUID, capacity int) error {
	var overflow bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM policy_application_acknowledgements WHERE endpoint_id=$1 OFFSET $2)`, device, capacity).Scan(&overflow); err != nil || !overflow {
		return err
	}
	// Read both setup linkage paths in the delete's snapshot. This preserves
	// existing evidence only; it does not assert new enrolment authority or
	// wait for an MDM channel lock.
	_, err := tx.Exec(ctx, `WITH setup_receipt AS (
		SELECT ack.acknowledgement_id
		FROM mdm_agent_device_correlations c
		JOIN mdm_devices m ON m.device_channel_id=c.device_channel_id
		JOIN mdm_enrolments e ON e.device_channel_id=m.device_channel_id AND e.user_channel_id IS NULL AND e.enrolment_type='device'
		JOIN mdm_activation_lock_authentications w ON w.device_channel_id=m.device_channel_id AND w.authentication_generation=m.authentication_generation
		JOIN policy_application_acknowledgements ack ON ack.endpoint_id=c.agent_device_id AND ack.outcome='applied'
		WHERE c.agent_device_id=$1 AND c.status='verified'
		AND NOT EXISTS (SELECT 1 FROM mdm_agent_device_correlations other
			WHERE other.agent_device_id=c.agent_device_id AND other.id<>c.id AND other.status IN ('verified','high'))
		AND (
			(ack.policy_delivery_id IS NULL AND ack.setup_enrolment_id=e.id AND ack.setup_authentication_generation=w.authentication_generation
				AND EXISTS (SELECT 1 FROM policy_delivery_records d WHERE d.endpoint_id=ack.endpoint_id AND d.effective_revision=ack.effective_revision
					AND d.setup_enrolment_id=ack.setup_enrolment_id AND d.setup_authentication_generation=ack.setup_authentication_generation))
			OR EXISTS (SELECT 1 FROM policy_setup_deliveries d WHERE d.delivery_id=ack.policy_delivery_id AND d.endpoint_id=ack.endpoint_id
				AND d.effective_revision=ack.effective_revision AND d.enrolment_id=e.id AND d.authentication_generation=w.authentication_generation)
		)
		ORDER BY ack.received_at, ack.acknowledgement_id LIMIT 1
	), latest_projection AS (
		SELECT acknowledgement_id FROM policy_application_acknowledgements WHERE endpoint_id=$1
		AND effective_revision=(SELECT max(effective_revision) FROM policy_delivery_records WHERE endpoint_id=$1)
		ORDER BY received_at DESC, acknowledgement_id DESC LIMIT 1
	) DELETE FROM policy_application_acknowledgements AS receipt USING (
		SELECT acknowledgement_id FROM policy_application_acknowledgements WHERE endpoint_id=$1
		ORDER BY (acknowledgement_id=$2 OR acknowledgement_id IN (SELECT acknowledgement_id FROM setup_receipt)
			OR acknowledgement_id IN (SELECT acknowledgement_id FROM latest_projection)) DESC,
			received_at DESC, acknowledgement_id DESC OFFSET $3
	) AS expired WHERE receipt.endpoint_id=$1 AND receipt.acknowledgement_id=expired.acknowledgement_id`, device, id, capacity)
	return err
}

// The insert and delete share a statement snapshot: the new refusal is not
// visible to the delete, so its slot is reserved in the cap.
func recordRefusal(ctx context.Context, tx pgx.Tx, device, id uuid.UUID, revision int64, disposition string, now time.Time) error {
	_, err := tx.Exec(ctx, `WITH incoming AS (
		INSERT INTO policy_application_acknowledgement_audits(endpoint_id,acknowledgement_id,effective_revision,disposition,occurred_at)
		VALUES ($1,$2,$3,$4,$5)
	) DELETE FROM policy_application_acknowledgement_audits AS refusal USING (
		SELECT id FROM policy_application_acknowledgement_audits WHERE endpoint_id=$1 ORDER BY occurred_at DESC, id DESC OFFSET $6
	) AS expired WHERE refusal.endpoint_id=$1 AND refusal.id=expired.id`,
		device, id, revision, disposition, now, policyevidence.LimitsV1().ApplicationRefusalsPerDevice-1)
	return err
}

// Only new explicit reports reach this check, after exact historical replay
// and first delivery. No policy/head lock is needed on the receipt path.
func checkScopedDelivery(ctx context.Context, tx pgx.Tx, endpointID pgtype.UUID, revision int64, delivery pgtype.UUID) error {
	var deliveredFor setupbinding.Binding
	err := tx.QueryRow(ctx, `SELECT enrolment_id,authentication_generation FROM policy_setup_deliveries
 WHERE delivery_id=$1 AND endpoint_id=$2 AND effective_revision=$3`, delivery, endpointID, revision).Scan(&deliveredFor.Enrolment, &deliveredFor.Generation)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeliveryNotCurrent
	}
	if err != nil {
		return ErrUnavailable
	}
	current, eligibility, err := setupbinding.Probe(ctx, tx, endpointID)
	if err != nil || eligibility == setupbinding.Busy {
		return ErrUnavailable
	}
	if eligibility != setupbinding.Eligible || current != deliveredFor {
		return ErrDeliveryNotCurrent
	}
	return nil
}
