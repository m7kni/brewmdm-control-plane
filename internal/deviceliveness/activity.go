// Package deviceliveness advances the durable endpoint activity projection at
// transaction-owned device authority seams.
package deviceliveness

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var ErrUnavailable = errors.New("authoritative device activity is unavailable")

const livenessWriteInterval = 60 * time.Second

// RecordAuthoritativeActivity advances endpoint liveness after the caller has
// re-established the active endpoint, key, and session hierarchy in the same
// transaction. Preliminary authorizers must not call it.
func RecordAuthoritativeActivity(ctx context.Context, tx pgx.Tx, deviceID string) (time.Time, error) {
	if tx == nil {
		return time.Time{}, ErrUnavailable
	}
	parsed, err := canonicalid.Read(deviceID)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	var lastSeenAt time.Time
	err = tx.QueryRow(ctx, `
		WITH observed AS (SELECT clock_timestamp() AS at)
		UPDATE managed_endpoints
		SET last_seen_at = GREATEST(last_seen_at, observed.at),
		    first_authoritative_activity_at = COALESCE(first_authoritative_activity_at, observed.at)
		FROM observed
		WHERE id = $1 AND status = 'active'
		  AND (first_authoritative_activity_at IS NULL OR last_seen_at <= observed.at - make_interval(secs => $2))
		RETURNING last_seen_at`, parsed, livenessWriteInterval.Seconds()).Scan(&lastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// Match the row lock held by the UPDATE until the caller's transaction ends.
		err = tx.QueryRow(ctx, `SELECT last_seen_at FROM managed_endpoints
			WHERE id = $1 AND status = 'active' FOR NO KEY UPDATE`, parsed).Scan(&lastSeenAt)
	}
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	return lastSeenAt.UTC(), nil
}
