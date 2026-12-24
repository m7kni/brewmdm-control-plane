package credentialalarm

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// adeReadTimeout bounds the custody read: prepared custody refuses an
// unbounded context, and a maintenance tick must not wait on it indefinitely.
const adeReadTimeout = 30 * time.Second

// ADEExpirySource is the renewal-only projection of ADE token custody.
type ADEExpirySource interface {
	ExpiryAlarm(context.Context) (*ade.TokenExpiryAlarm, error)
}

// Publisher fans a notification out through the caller's transaction.
type Publisher interface {
	PublishInTx(context.Context, pgx.Tx, notification.EventType, string) error
}

// ReportADETokenExpiry consumes the ADE custody expiry projection and emits at
// most one MDMCredentialExpiring notification per (token expiry, window).
// Missing or unauthenticated custody is not an alarm: the ADE status read
// reports that state. A stale custody read skips the tick. Only the expiry instant and window leave the
// projection; server identity and the account hint are never read here.
func ReportADETokenExpiry(ctx context.Context, pool *pgxpool.Pool, source ADEExpirySource, publisher Publisher) (bool, error) {
	if ctx == nil || pool == nil || source == nil || publisher == nil {
		return false, ErrInvalid
	}
	readCtx, cancel := context.WithTimeout(ctx, adeReadTimeout)
	alarm, err := source.ExpiryAlarm(readCtx)
	cancel()
	// Missing custody, unconverted legacy custody and a custody change that
	// lands between preparation and comparison are not alarms: the tick is
	// skipped and the next tick reads the settled state.
	if errors.Is(err, ade.ErrCustodyUnavailable) || errors.Is(err, ade.ErrConversionRequired) || errors.Is(err, ade.ErrStaleImport) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if alarm == nil {
		return false, nil
	}
	expiresAt := alarm.ExpiresAt
	window, ok := WindowForDays(alarm.WindowDays, alarm.Expired)
	if !ok || expiresAt.IsZero() {
		return false, ErrInvalid
	}
	recorded := false
	err = store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		id, claimed, err := Claim(ctx, tx, KindADEToken, expiresAt, window, now)
		if err != nil || !claimed {
			return err
		}
		if err := publisher.PublishInTx(ctx, tx, notification.MDMCredentialExpiring, id.String()); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	return recorded, err
}
