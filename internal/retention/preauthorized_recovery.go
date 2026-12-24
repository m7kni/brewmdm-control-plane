package retention

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// closePreauthorizedRecovery releases the live reference to a revoked device
// after claim retention. The use keeps the device ID and the successor keeps
// its repair key pin. No token accounting, receipt or audit record changes.
func closePreauthorizedRecovery(ctx context.Context, tx pgx.Tx, cutoff pgtype.Timestamptz, now time.Time, batchSize int32) (int64, error) {
	// Completion also locks the use. Revocation cannot be undone, so a busy
	// use can wait for the next sweep without reopening recovery.
	tag, err := tx.Exec(ctx, `WITH candidates AS MATERIALIZED (
		SELECT u.id
		FROM device_enrollment_claims AS c
		JOIN preauthorized_enrollment_authorization_uses AS u ON u.claim_id=c.id
			AND u.device_id=c.reserved_device_id AND u.key_id=c.reserved_key_id
		JOIN managed_endpoints AS e ON e.id=u.endpoint_id AND e.id=u.device_id
			AND e.enrollment_authorization_use_id=u.id AND e.enrollment_approval_source='preauthorized'
		WHERE c.expires_at < $1
			AND u.state='consumed' AND u.consumed_at <= $3 AND u.recovery_closed_at IS NULL
			AND e.status='revoked' AND (e.retired_at IS NULL OR e.revoked_at=e.retired_at)
		ORDER BY c.expires_at,c.id
		LIMIT $2 FOR UPDATE OF u SKIP LOCKED
	)
	UPDATE preauthorized_enrollment_authorization_uses AS u SET endpoint_id=NULL,recovery_closed_at=$3
	FROM candidates WHERE candidates.id=u.id`, cutoff, batchSize, now)
	return tag.RowsAffected(), err
}
