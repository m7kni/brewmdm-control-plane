package maintenance

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/posture"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// captureFleetTrends samples the current authorities. It never backfills a missed day or
// replaces a recorded metric. A later tick may sample today after its first refresh.
func captureFleetTrends(ctx context.Context, pool *pgxpool.Pool) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		day := now.Truncate(24 * time.Hour)
		var hasPosture, hasLiveness, hasVulnerabilities bool
		if err := tx.QueryRow(ctx, `SELECT COALESCE(bool_or(metric = 'posture'), false),
COALESCE(bool_or(metric = 'liveness'), false), COALESCE(bool_or(metric = 'vulnerabilities'), false)
FROM daily_fleet_trends WHERE day = ($1::timestamptz AT TIME ZONE 'UTC')::date`, now).Scan(&hasPosture, &hasLiveness, &hasVulnerabilities); err != nil {
			return err
		}
		if !hasPosture {
			if err := capturePosture(ctx, tx, now); err != nil {
				return fmt.Errorf("capture posture: %w", err)
			}
		}
		if !hasLiveness {
			if err := captureLiveness(ctx, tx, now); err != nil {
				return fmt.Errorf("capture liveness: %w", err)
			}
		}
		if !hasVulnerabilities {
			return captureVulnerabilities(ctx, tx, day, now)
		}
		return nil
	})
}

// captureVulnerabilities records the first observed answer for the UTC day,
// even when it cannot support a total. Without a same-day refresh there is no
// answer to record yet. Checkout removes a subject, not a finding resolution.
func captureVulnerabilities(ctx context.Context, tx pgx.Tx, day, now time.Time) error {
	evidence, err := advisory.ObserveDailyFindings(ctx, tx, day, now)
	if err != nil || evidence == nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO daily_fleet_trends (day, metric, dimension, count, observed_at, completeness, reported_count)
VALUES (($1::timestamptz AT TIME ZONE 'UTC')::date, 'vulnerabilities', 'open', $2, $1, $3, $4)
ON CONFLICT DO NOTHING`, now, evidence.Count, evidence.Completeness, evidence.ReportedCount)
	return err
}

func capturePosture(ctx context.Context, tx pgx.Tx, now time.Time) error {
	states := []posture.State{posture.StateCompliant, posture.StateNonCompliant, posture.StateStale, posture.StateUnknown, posture.StateEvaluationError}
	counts := make([]int64, len(states))
	if err := posture.VisitComplianceDevices(ctx, tx, now, func(device posture.Device) error {
		for i, state := range states {
			if state == device.Verdict.State {
				counts[i]++
				return nil
			}
		}
		return posture.ErrUnavailable
	}); err != nil {
		return err
	}
	dimensions := make([]string, len(states))
	for i, state := range states {
		dimensions[i] = string(state)
	}
	return insertTrend(ctx, tx, now, "posture", dimensions, counts)
}

func captureLiveness(ctx context.Context, tx pgx.Tx, now time.Time) error {
	var cutoff time.Time
	if err := tx.QueryRow(ctx, `SELECT $1::timestamptz - stale_after FROM endpoint_liveness_runtime_policy WHERE singleton`, now).Scan(&cutoff); err != nil {
		return err
	}
	var current, stale, neverSeen, retired int64
	if err := tx.QueryRow(ctx, `SELECT
count(*) FILTER (WHERE status = 'active' AND first_authoritative_activity_at IS NOT NULL AND last_seen_at >= $1),
count(*) FILTER (WHERE status = 'active' AND first_authoritative_activity_at IS NOT NULL AND last_seen_at < $1),
count(*) FILTER (WHERE status = 'active' AND first_authoritative_activity_at IS NULL),
count(*) FILTER (WHERE retired_at IS NOT NULL)
FROM managed_endpoints`, cutoff).Scan(&current, &stale, &neverSeen, &retired); err != nil {
		return err
	}
	return insertTrend(ctx, tx, now, "liveness", []string{"current", "stale", "never-seen", "retired"}, []int64{current, stale, neverSeen, retired})
}

func insertTrend(ctx context.Context, tx pgx.Tx, now time.Time, metric string, dimensions []string, counts []int64) error {
	_, err := tx.Exec(ctx, `INSERT INTO daily_fleet_trends (day, metric, dimension, count, observed_at)
SELECT ($1::timestamptz AT TIME ZONE 'UTC')::date, $2, series.dimension, series.count, $1
FROM unnest($3::text[], $4::bigint[]) AS series(dimension, count)
ON CONFLICT DO NOTHING`, now, metric, dimensions, counts)
	return err
}
