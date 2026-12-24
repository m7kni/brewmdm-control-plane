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

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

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
		var existing struct {
			endpoint     uuid.UUID
			revision     int64
			outcome      string
			reason       *string
			occurredWire string
			received     time.Time
			delivery     pgtype.UUID
		}
		err = tx.QueryRow(ctx, `SELECT endpoint_id,effective_revision,outcome,reason,occurred_at_wire,received_at,policy_delivery_id FROM policy_application_acknowledgements WHERE acknowledgement_id=$1`, id).Scan(&existing.endpoint, &existing.revision, &existing.outcome, &existing.reason, &existing.occurredWire, &existing.received, &existing.delivery)
		if err == nil {
			same := existing.endpoint == endpointID && existing.revision == effectiveRevision && existing.outcome == string(v.Outcome) && equalReason(existing.reason, v.Reason) && existing.occurredWire == v.OccurredAt && existing.delivery == delivery
			if same {
				result = Result{Status: "replayed", ReceivedAt: existing.received}
				return nil
			}
			if _, auditErr := tx.Exec(ctx, `INSERT INTO policy_application_acknowledgement_audits(endpoint_id,acknowledgement_id,effective_revision,disposition,occurred_at) VALUES ($1,$2,$3,'conflicting-idempotency-reuse',$4)`, endpointID, id, v.EffectiveRevision, now); auditErr != nil {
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
			if _, auditErr := tx.Exec(ctx, `INSERT INTO policy_application_acknowledgement_audits(endpoint_id,acknowledgement_id,effective_revision,disposition,occurred_at) VALUES ($1,$2,$3,'undelivered-revision',$4)`, endpointID, id, v.EffectiveRevision, now); auditErr != nil {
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
		_, err = tx.Exec(ctx, `INSERT INTO policy_application_acknowledgements(acknowledgement_id,endpoint_id,effective_revision,outcome,reason,occurred_at_wire,occurred_at,received_at,setup_enrolment_id,setup_authentication_generation,policy_delivery_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, endpointID, effectiveRevision, string(v.Outcome), v.Reason, v.OccurredAt, occurred, now, binding.Enrolment, binding.Generation, delivery)
		if err != nil {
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

func equalReason(a, b *string) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}
