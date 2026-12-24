package notification

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrInvalidLivenessDetector = errors.New("notification liveness detector is invalid")

// LivenessDetector records one audited notification fact for each continuous
// absence. A renewed authoritative activity observation clears that fact's
// dedupe state, allowing a later absence to be reported again.
type LivenessDetector struct {
	pool      *pgxpool.Pool
	appender  audit.Appender
	threshold time.Duration
	// thresholdSource, when set, is the runtime threshold read per pass
	// (WithThresholdSource); threshold is its fallback.
	thresholdSource func(context.Context) time.Duration
}

// WithThresholdSource makes each pass read its stopped-reporting threshold
// from source, the Owner's runtime setting, so a change applies at the next
// pass without a restart. A non-positive value is ignored.
func (detector *LivenessDetector) WithThresholdSource(source func(context.Context) time.Duration) *LivenessDetector {
	if detector != nil {
		detector.thresholdSource = source
	}
	return detector
}

func NewLivenessDetector(pool *pgxpool.Pool, appender audit.Appender, threshold time.Duration) (*LivenessDetector, error) {
	if pool == nil || appender == nil || threshold <= 0 {
		return nil, ErrInvalidLivenessDetector
	}
	return &LivenessDetector{pool: pool, appender: appender, threshold: threshold}, nil
}

// Run evaluates real PostgreSQL endpoint activity and atomically appends an
// audited stopped-reporting fact only for newly stale endpoints.
func (detector *LivenessDetector) Run(ctx context.Context) (int, error) {
	if detector == nil || detector.pool == nil || detector.appender == nil || detector.threshold <= 0 || ctx == nil {
		return 0, ErrInvalidLivenessDetector
	}
	threshold := detector.threshold
	if detector.thresholdSource != nil {
		if current := detector.thresholdSource(ctx); current > 0 {
			threshold = current
		}
	}
	reported := 0
	txCtx := obs.WithTransactionOperation(ctx, obs.TransactionNotificationLivenessEvaluate)
	err := store.WithTx(txCtx, detector.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
WITH stale AS (
    SELECT id
    FROM managed_endpoints
    WHERE status = 'active'
      AND first_authoritative_activity_at IS NOT NULL
      AND last_seen_at < clock_timestamp() - $1::interval
), recovered AS (
    DELETE FROM endpoint_stopped_reporting AS reported
    WHERE NOT EXISTS (SELECT 1 FROM stale WHERE stale.id = reported.endpoint_id)
)
INSERT INTO endpoint_stopped_reporting (endpoint_id, reported_at)
SELECT id, clock_timestamp() FROM stale
ON CONFLICT (endpoint_id) DO NOTHING
RETURNING endpoint_id, reported_at`, threshold.String())
		if err != nil {
			return err
		}
		type report struct {
			endpointID uuid.UUID
			reportedAt time.Time
		}
		var reports []report
		for rows.Next() {
			var endpointID uuid.UUID
			var reportedAt time.Time
			if err := rows.Scan(&endpointID, &reportedAt); err != nil {
				rows.Close()
				return err
			}
			reports = append(reports, report{endpointID: endpointID, reportedAt: reportedAt})
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()
		for _, report := range reports {
			entry, err := audit.NewDeviceStoppedReporting(audit.Server(), report.endpointID.String(), report.reportedAt.UTC())
			if err != nil {
				return err
			}
			if err := detector.appender.Append(ctx, tx, entry); err != nil {
				return err
			}
			reported++
		}
		return nil
	})
	return reported, err
}
