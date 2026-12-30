// Package policyterm owns install-candidate evidence ingestion for the
// additive effective-policy terms.
package policyterm

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/licenceevidence"
	"github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/policyevidence"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("policy term input is invalid")
	ErrUnauthorized = errors.New("policy term authority is unavailable")
	ErrConflict     = errors.New("policy term evidence conflicts")
	ErrUnavailable  = errors.New("policy term service is unavailable")
)

type EvidenceReceipt struct {
	ObservationID string    `json:"observationId"`
	CollectedAt   time.Time `json:"collectedAt"`
	Replayed      bool      `json:"replayed"`
}

type EvidenceService struct{ pool *pgxpool.Pool }

func NewEvidenceService(pool *pgxpool.Pool) *EvidenceService { return &EvidenceService{pool: pool} }

func (service *EvidenceService) Report(ctx context.Context, deviceID string, raw []byte) (EvidenceReceipt, error) {
	if service == nil || service.pool == nil || ctx == nil {
		return EvidenceReceipt{}, ErrUnavailable
	}
	device, err := canonicalid.Read(deviceID)
	if err != nil {
		return EvidenceReceipt{}, ErrUnauthorized
	}
	evidence, err := licenceevidence.DecodeV1(raw)
	if err != nil {
		return EvidenceReceipt{}, ErrInvalidInput
	}
	observation, err := canonicalid.Read(evidence.ObservationID)
	if err != nil {
		return EvidenceReceipt{}, ErrInvalidInput
	}
	collectedAt, err := time.Parse(time.RFC3339Nano, evidence.CollectedAt)
	if err != nil {
		return EvidenceReceipt{}, ErrInvalidInput
	}
	result := EvidenceReceipt{ObservationID: evidence.ObservationID, CollectedAt: collectedAt.UTC()}
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT status='active' FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device).Scan(&active); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if !active {
			return ErrUnauthorized
		}
		var stored []byte
		replayErr := tx.QueryRow(ctx, `SELECT raw_evidence FROM install_candidate_licence_evidence WHERE device_id=$1 AND observation_id=$2`, device, observation).Scan(&stored)
		if replayErr == nil {
			if !bytes.Equal(stored, raw) {
				return ErrConflict
			}
			result.Replayed = true
			return nil
		}
		if !errors.Is(replayErr, pgx.ErrNoRows) {
			return replayErr
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if collectedAt.After(now.Add(time.Duration(protocol.HomebrewInventoryFutureSkewSeconds) * time.Second)) {
			return ErrInvalidInput
		}
		if _, err := tx.Exec(ctx, `INSERT INTO install_candidate_licence_evidence
			(device_id,observation_id,collected_at,candidate_kind,candidate_identity,closure_complete,raw_evidence,received_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, device, observation, collectedAt.UTC(), evidence.Candidate.Kind, evidence.Candidate.Identity, evidence.ClosureComplete, raw, now); err != nil {
			return err
		}
		for _, entry := range evidence.Packages {
			if _, err := tx.Exec(ctx, `INSERT INTO install_candidate_licence_evidence_packages
				(device_id,observation_id,package_kind,package_identity,direct,closure_depth,licence_expression)
				VALUES ($1,$2,$3,$4,$5,$6,$7)`, device, observation, entry.Package.Kind, entry.Package.Identity, entry.Direct, int64(entry.ClosureDepth), entry.LicenceExpression); err != nil { // #nosec G115 -- protocol maximum is bounded far below MaxInt64.
				return err
			}
		}
		// Rank prior receipts by server time, not by the collection clock. The
		// endpoint lock covers both the insert and eviction, including child rows.
		_, err = tx.Exec(ctx, `DELETE FROM install_candidate_licence_evidence AS evidence USING (
			SELECT observation_id FROM install_candidate_licence_evidence
			WHERE device_id=$1 AND observation_id<>$2 ORDER BY received_at DESC, observation_id DESC OFFSET $3
		) AS expired WHERE evidence.device_id=$1 AND evidence.observation_id=expired.observation_id`,
			device, observation, policyevidence.LimitsV1().CandidateReportsPerDevice-1)
		return err
	})
	if err != nil {
		switch {
		case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrConflict), errors.Is(err, ErrInvalidInput):
			return EvidenceReceipt{}, err
		default:
			return EvidenceReceipt{}, ErrUnavailable
		}
	}
	return result, nil
}
