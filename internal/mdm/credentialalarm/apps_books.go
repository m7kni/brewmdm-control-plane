package credentialalarm

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReportAppsBooksTokenExpiry alarms each Apps and Books location on the expiry
// of its active custody record, on the shared 60/30/14/7-day and expired
// schedule, with at most one MDMCredentialExpiring notification per (token
// expiry, window). Locations whose tokens expire at the same instant share one.
//
// The active record is the runtime token the location's custody head names,
// and a quarantined head has none: it is the credential every Apps and Books
// call uses. Nothing is decrypted, and only the expiry instant is read.
func ReportAppsBooksTokenExpiry(ctx context.Context, pool *pgxpool.Pool, publisher Publisher) (bool, error) {
	if ctx == nil || pool == nil || publisher == nil {
		return false, ErrInvalid
	}
	recorded := false
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		recorded = false
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT DISTINCT r.expires_at FROM mdm_apps_books_custody_heads h JOIN mdm_apps_books_custody_records r ON r.id=h.credential_version AND r.unit_id=h.unit_id WHERE NOT h.quarantined AND r.kind='runtime-token' ORDER BY r.expires_at`)
		if err != nil {
			return err
		}
		expiries, err := pgx.CollectRows(rows, pgx.RowTo[time.Time])
		if err != nil {
			return err
		}
		for _, expiresAt := range expiries {
			window, alarming := WindowAt(now, expiresAt)
			if !alarming {
				continue
			}
			id, claimed, err := Claim(ctx, tx, KindAppsBooksToken, expiresAt, window, now)
			if err != nil {
				return err
			}
			if !claimed {
				continue
			}
			if err := publisher.PublishInTx(ctx, tx, notification.MDMCredentialExpiring, id.String()); err != nil {
				return err
			}
			recorded = true
		}
		return nil
	})
	if err != nil {
		return false, err
	}
	return recorded, nil
}
