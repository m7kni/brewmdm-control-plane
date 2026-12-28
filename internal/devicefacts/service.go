// Package devicefacts accepts and projects authenticated device-fact records.
package devicefacts

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceauthority"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefactsrecord"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("device facts input is invalid")
	ErrTooLarge     = devicefactsrecord.ErrTooLarge
	ErrUnauthorized = errors.New("device facts authority is unavailable")
	ErrConflict     = errors.New("device facts observation conflicts")
	ErrNotFound     = errors.New("device facts are not available")
	ErrUnavailable  = errors.New("device facts service is unavailable")
	// ErrCollectedAtInFuture refuses a report stamped later than the server's
	// accept time plus the protocol's device-facts future-skew bound.
	ErrCollectedAtInFuture = errors.New("device facts collectedAt is beyond the future-skew bound")
)

type ReportResult struct {
	Status        string    `json:"status"`
	ObservationID string    `json:"observationId"`
	CollectedAt   time.Time `json:"collectedAt"`
	AcceptedAt    time.Time `json:"acceptedAt"`
	BecameCurrent bool      `json:"becameCurrent"`
}

type Current struct {
	DeviceID      string                   `json:"deviceId"`
	ObservationID string                   `json:"observationId"`
	CollectedAt   time.Time                `json:"collectedAt"`
	AcceptedAt    time.Time                `json:"acceptedAt"`
	Facts         devicefactsrecord.Record `json:"facts"`
}

type Service struct {
	pool *pgxpool.Pool
	// now is the server clock the future-skew bound is measured against. It is
	// a field only so tests can pin it; production always uses time.Now.
	now func() time.Time
}

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool, now: time.Now} }

// futureSkewBound is the protocol's device-facts future-skew bound; there is
// deliberately no local fallback value.
const futureSkewBound = time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second

func (service *Service) clock() time.Time {
	if service.now == nil {
		return time.Now()
	}
	return service.now()
}

func (service *Service) Report(ctx context.Context, token endpoint.SessionTokenDigest, raw []byte) (ReportResult, error) {
	if service == nil || service.pool == nil || ctx == nil || len(token) != sha256.Size || len(raw) == 0 {
		return ReportResult{}, ErrUnavailable
	}
	// Exactly one strict decoder, selected by the exact revision, runs over
	// the original bytes; their digest stays the content identity.
	facts, err := devicefactsrecord.Decode(raw)
	if errors.Is(err, devicefactsrecord.ErrTooLarge) {
		return ReportResult{}, ErrTooLarge
	}
	if err != nil {
		return ReportResult{}, ErrInvalidInput
	}
	collectedAt, err := time.Parse(time.RFC3339, facts.CollectedAt())
	if err != nil {
		return ReportResult{}, ErrInvalidInput
	}
	// Refuse before any read or write: a report stamped beyond the bound would
	// otherwise become the head and outrank every later legitimate report.
	if collectedAt.After(service.clock().Add(futureSkewBound)) {
		return ReportResult{}, ErrCollectedAtInFuture
	}
	digest := sha256.Sum256(raw)
	observationID := uuid.New()
	var result ReportResult
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		authority, err := deviceauthority.ResolveActiveSession(ctx, tx, token)
		if errors.Is(err, deviceauthority.ErrUnauthorized) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		deviceID, err := canonicalid.Read(authority.DeviceID)
		if err != nil {
			return ErrUnavailable
		}
		// ResolveActiveSession already locked this endpoint in this transaction.
		// Check its stored classification before revealing any replay or conflict.
		var platform *string
		if err := tx.QueryRow(ctx, `SELECT platform FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&platform); err != nil {
			return ErrUnavailable
		}
		if !facts.AllowsEndpointPlatform(platform) {
			return ErrUnauthorized
		}

		var existingID uuid.UUID
		var existingCollected, existingAccepted time.Time
		err = tx.QueryRow(ctx, `SELECT id, collected_at, accepted_at FROM device_fact_observations WHERE device_id = $1 AND content_digest = $2`, deviceID, digest[:]).Scan(&existingID, &existingCollected, &existingAccepted)
		if err == nil {
			result = ReportResult{Status: "replayed", ObservationID: existingID.String(), CollectedAt: existingCollected.UTC(), AcceptedAt: existingAccepted.UTC()}
			_ = tx.QueryRow(ctx, `SELECT observation_id = $2 FROM device_fact_heads WHERE device_id = $1`, deviceID, existingID).Scan(&result.BecameCurrent)
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		var conflict bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_fact_observations WHERE device_id = $1 AND collected_at = $2)`, deviceID, collectedAt).Scan(&conflict); err != nil {
			return ErrUnavailable
		}
		if conflict {
			return ErrConflict
		}
		var acceptedAt time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&acceptedAt); err != nil {
			return ErrUnavailable
		}
		inserted, err := tx.Exec(ctx, `INSERT INTO device_fact_observations (id, device_id, collected_at, accepted_at, content_digest, facts)
			VALUES ($1, $2, $3, $4, $5, $6::jsonb)
			ON CONFLICT DO NOTHING`, observationID, deviceID, collectedAt.UTC(), acceptedAt.UTC(), digest[:], raw)
		if err != nil {
			return ErrUnavailable
		}
		if inserted.RowsAffected() == 0 {
			err = tx.QueryRow(ctx, `SELECT id, collected_at, accepted_at FROM device_fact_observations WHERE device_id = $1 AND content_digest = $2`, deviceID, digest[:]).Scan(&existingID, &existingCollected, &existingAccepted)
			if err == nil {
				result = ReportResult{Status: "replayed", ObservationID: existingID.String(), CollectedAt: existingCollected.UTC(), AcceptedAt: existingAccepted.UTC()}
				_ = tx.QueryRow(ctx, `SELECT observation_id = $2 FROM device_fact_heads WHERE device_id = $1`, deviceID, existingID).Scan(&result.BecameCurrent)
				return nil
			}
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrConflict
			}
			return ErrUnavailable
		}
		command, err := tx.Exec(ctx, `INSERT INTO device_fact_heads (device_id, observation_id, collected_at, accepted_at) VALUES ($1, $2, $3, $4)
			ON CONFLICT (device_id) DO UPDATE SET observation_id = EXCLUDED.observation_id, collected_at = EXCLUDED.collected_at, accepted_at = EXCLUDED.accepted_at
			WHERE device_fact_heads.collected_at < EXCLUDED.collected_at`, deviceID, observationID, collectedAt.UTC(), acceptedAt.UTC())
		if err != nil {
			return ErrUnavailable
		}
		result = ReportResult{Status: "committed", ObservationID: observationID.String(), CollectedAt: collectedAt.UTC(), AcceptedAt: acceptedAt.UTC(), BecameCurrent: command.RowsAffected() == 1}
		return nil
	})
	if err != nil {
		return ReportResult{}, err
	}
	return result, nil
}

// Current authorizes a live general browser session for fleet reads inside the
// same read-only transaction that loads the projection.
func (service *Service) Current(ctx context.Context, session auth.Session, deviceID string) (Current, error) {
	if service == nil || service.pool == nil || ctx == nil || (session.AgentGrant == nil && session.Scope != authz.GeneralSession) {
		return Current{}, ErrUnauthorized
	}
	if session.AgentGrant == nil {
		if !canonicalid.Valid(session.UserID) || !canonicalid.Valid(session.ID) {
			return Current{}, ErrInvalidInput
		}
	}
	deviceUUID, deviceErr := canonicalid.Read(deviceID)
	if deviceErr != nil {
		return Current{}, ErrInvalidInput
	}
	var current Current
	err := store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		err = auth.RequireActorCapabilityRead(ctx, tx, session, now, authz.FleetRead)
		if errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrUnauthorized
		}
		if err != nil {
			return ErrUnavailable
		}
		var observationID uuid.UUID
		var raw json.RawMessage
		var platform *string
		err = tx.QueryRow(ctx, `SELECT observation.id, observation.collected_at, observation.accepted_at, observation.facts, endpoint.platform
			FROM device_fact_heads AS head JOIN device_fact_observations AS observation ON observation.id = head.observation_id
			JOIN managed_endpoints AS endpoint ON endpoint.id = head.device_id
			WHERE head.device_id = $1`, deviceUUID).Scan(&observationID, &current.CollectedAt, &current.AcceptedAt, &raw, &platform)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return ErrUnavailable
		}
		facts, err := devicefactsrecord.Decode(raw)
		if err != nil {
			return ErrUnavailable
		}
		if !facts.AllowsEndpointPlatform(platform) {
			return ErrNotFound
		}
		current.DeviceID, current.ObservationID, current.Facts = deviceUUID.String(), observationID.String(), facts
		current.CollectedAt, current.AcceptedAt = current.CollectedAt.UTC(), current.AcceptedAt.UTC()
		return nil
	})
	if err != nil {
		return Current{}, err
	}
	return current, nil
}

func (service *Service) currentForDevice(ctx context.Context, deviceID string) (Current, error) {
	if service == nil || service.pool == nil {
		return Current{}, ErrUnavailable
	}
	deviceUUID, err := canonicalid.Read(deviceID)
	if err != nil {
		return Current{}, ErrInvalidInput
	}
	var current Current
	var observationID uuid.UUID
	var raw json.RawMessage
	err = service.pool.QueryRow(ctx, `SELECT observation.id, observation.collected_at, observation.accepted_at, observation.facts FROM device_fact_heads AS head JOIN device_fact_observations AS observation ON observation.id = head.observation_id WHERE head.device_id = $1`, deviceUUID).Scan(&observationID, &current.CollectedAt, &current.AcceptedAt, &raw)
	if err != nil {
		return Current{}, ErrUnavailable
	}
	facts, err := devicefactsrecord.Decode(raw)
	if err != nil {
		return Current{}, ErrUnavailable
	}
	current.DeviceID, current.ObservationID, current.Facts = deviceUUID.String(), observationID.String(), facts
	return current, nil
}
