package accountdriven

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/clientaddr"
	bounds "github.com/m7kni/brewmdm-protocol/go/accountdriven"
)

const globalCeremonyLock = "brewmdm.mdm.account-driven.ceremonies/v1"

func lockCeremonyAdmission(ctx context.Context, tx pgx.Tx, key string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, key)
	return err
}

// SweepUnfinished removes ceremonies that can no longer be completed. They
// would otherwise stay for good and slow the server-wide count below.
func SweepUnfinished(ctx context.Context, pool *pgxpool.Pool, now time.Time) error {
	_, err := pool.Exec(ctx, `DELETE FROM mdm_account_driven_ceremonies
		WHERE state <> 'redeemed' AND COALESCE(token_expires_at, expires_at) <= $1`, now)
	return err
}

// The server-wide ceiling protects the database. Each client address and each
// IPv6 /56 has its own, much smaller allowance in front of it. Persisted
// timestamps and transaction locks apply this one across daemon restarts and
// replicas.
func checkGlobalCeremonyAdmission(ctx context.Context, tx pgx.Tx) error {
	limits := clientaddr.EnrolmentLimits
	var recent, active int64
	if err := tx.QueryRow(ctx, `
		WITH instant AS MATERIALIZED (SELECT clock_timestamp() AS now)
		SELECT
			(SELECT count(*) FROM mdm_account_driven_ceremonies
			 WHERE created_at > instant.now - make_interval(secs => $1)),
			(SELECT count(*) FROM mdm_account_driven_ceremonies
			 WHERE state IN ('challenged','started') AND expires_at > instant.now)
			+ (SELECT count(*) FROM mdm_account_driven_ceremonies
			   WHERE state = 'authenticated' AND token_expires_at > instant.now)
		FROM instant`, float64(limits.WindowSeconds)).Scan(&recent, &active); err != nil {
		return err
	}
	if recent >= int64(limits.AccountDrivenServerStarts) || active >= int64(limits.AccountDrivenServerActive) {
		return errRateLimited
	}
	return nil
}

// The rolling ceiling admits at most one burst per full refill interval. It can
// defer a retry after a dense burst.
func checkAccountCeremonyAdmission(ctx context.Context, tx pgx.Tx, identity uuid.UUID) error {
	if err := lockCeremonyAdmission(ctx, tx, globalCeremonyLock+":"+identity.String()); err != nil {
		return err
	}
	const refillWindow = float64(bounds.AccountDrivenV1AuthenticationStartAccountBurst *
		bounds.AccountDrivenV1AuthenticationStartAccountRefillSeconds)
	var recent, active int64
	if err := tx.QueryRow(ctx, `
		WITH instant AS MATERIALIZED (SELECT clock_timestamp() AS now)
		SELECT
			(SELECT count(*) FROM mdm_account_driven_ceremonies
			 WHERE oidc_identity_id = $1 AND authenticated_at > instant.now - make_interval(secs => $2)),
			(SELECT count(*) FROM mdm_account_driven_ceremonies
			 WHERE state = 'authenticated' AND oidc_identity_id = $1 AND token_expires_at > instant.now)
		FROM instant`, identity, refillWindow).Scan(&recent, &active); err != nil {
		return err
	}
	if recent >= int64(bounds.AccountDrivenV1AuthenticationStartAccountBurst) ||
		active >= int64(bounds.AccountDrivenV1AccountActiveCeremonies) {
		return errRateLimited
	}
	return nil
}
