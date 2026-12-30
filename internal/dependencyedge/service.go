// Package dependencyedge ingests protocol-validated Homebrew dependency observations.
package dependencyedge

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalidInput = errors.New("dependency edge input is invalid")
	ErrUnauthorized = errors.New("dependency edge authority is unavailable")
	ErrUnavailable  = errors.New("dependency edge service is unavailable")
)

const reportFutureSkew = time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second

type Document = protocol.HomebrewDependencyEdgesV1

func Decode(raw []byte) (Document, error) { return protocol.DecodeHomebrewDependencyEdgesV1(raw) }

type ReportResult struct {
	ObservationID string    `json:"observationId"`
	CollectedAt   time.Time `json:"collectedAt"`
	BecameCurrent bool      `json:"becameCurrent"`
}
type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

func (s *Service) Report(ctx context.Context, deviceID string, raw []byte) (ReportResult, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return ReportResult{}, ErrUnavailable
	}
	device, err := canonicalid.Read(deviceID)
	if err != nil {
		return ReportResult{}, ErrUnauthorized
	}
	document, err := Decode(raw)
	if err != nil {
		return ReportResult{}, ErrInvalidInput
	}
	collected, err := time.Parse(time.RFC3339, document.CollectedAt)
	latest := time.Now().Add(reportFutureSkew)
	if err != nil || collected.After(latest) {
		return ReportResult{}, ErrInvalidInput
	}
	collected = collected.UTC()
	observation := uuid.New()
	digest := sha256.Sum256(raw)
	result := ReportResult{ObservationID: observation.String(), CollectedAt: collected}
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(ctx, `SELECT status = 'active' FROM managed_endpoints WHERE id=$1 FOR UPDATE`, device).Scan(&active); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		if !active {
			return ErrUnauthorized
		}
		var headAt time.Time
		headErr := tx.QueryRow(ctx, `SELECT collected_at FROM device_homebrew_dependency_edge_heads WHERE device_id=$1 FOR UPDATE`, device).Scan(&headAt)
		if headErr != nil && !errors.Is(headErr, pgx.ErrNoRows) {
			return headErr
		}
		result.BecameCurrent = errors.Is(headErr, pgx.ErrNoRows) || headAt.After(latest) || collected.After(headAt)
		now := time.Now().UTC()
		_, err := tx.Exec(ctx, `INSERT INTO homebrew_dependency_edge_observations (device_id,observation_id,collected_at,accepted_at,content_digest,became_current) VALUES ($1,$2,$3,$4,$5,$6)`, device, observation, collected, now, digest[:], result.BecameCurrent)
		if err != nil {
			return err
		}
		if !result.BecameCurrent {
			return nil
		}
		if _, err := tx.Exec(ctx, `DELETE FROM device_homebrew_dependency_edge_current WHERE device_id=$1`, device); err != nil {
			return err
		}
		if err := insertEdges(ctx, tx, device, observation, document); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO device_homebrew_dependency_edge_heads (device_id,observation_id,collected_at,accepted_at) VALUES ($1,$2,$3,$4) ON CONFLICT (device_id) DO UPDATE SET observation_id=EXCLUDED.observation_id,collected_at=EXCLUDED.collected_at,accepted_at=EXCLUDED.accepted_at`, device, observation, collected, now)
		return err
	})
	if err != nil {
		if errors.Is(err, ErrUnauthorized) {
			return ReportResult{}, err
		}
		return ReportResult{}, ErrUnavailable
	}
	return result, nil
}

// insertEdges writes every edge of the report with one statement, so that the
// time the device row stays locked does not include a round trip for each edge.
func insertEdges(ctx context.Context, tx pgx.Tx, device, observation uuid.UUID, document Document) error {
	var families, dependentTaps, dependents, dependencyTaps, dependencies []string
	for _, pkg := range document.Packages {
		for _, family := range []struct {
			name  string
			edges []protocol.HomebrewFormulaIdentityV1
		}{{"declared", pkg.DeclaredDependencies}, {"installed", pkg.InstalledDependencies}} {
			for _, edge := range family.edges {
				families = append(families, family.name)
				dependentTaps = append(dependentTaps, tap(pkg.Identity))
				dependents = append(dependents, pkg.Identity.Token)
				dependencyTaps = append(dependencyTaps, tap(edge))
				dependencies = append(dependencies, edge.Token)
			}
		}
	}
	_, err := tx.Exec(ctx, `INSERT INTO device_homebrew_dependency_edge_current (device_id,observation_id,family,dependent_tap_key,dependent_token,dependency_tap_key,dependency_token)
SELECT $1::uuid,$2::uuid,edge.* FROM unnest($3::text[],$4::text[],$5::text[],$6::text[],$7::text[]) AS edge(family,dependent_tap_key,dependent_token,dependency_tap_key,dependency_token)`, device, observation, families, dependentTaps, dependents, dependencyTaps, dependencies)
	return err
}
func tap(identity protocol.HomebrewFormulaIdentityV1) string {
	if identity.Tap == nil {
		return ""
	}
	return *identity.Tap
}
