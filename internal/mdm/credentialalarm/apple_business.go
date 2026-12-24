package credentialalarm

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/applebusiness"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// appleBusinessReadTimeout bounds the custody read of one maintenance tick.
const appleBusinessReadTimeout = 30 * time.Second

// AppleBusinessCredentialSource is the custody projection of the customer's
// Apple Business API key: only its configured expiry leaves custody.
type AppleBusinessCredentialSource interface {
	CredentialStatus(context.Context) (applebusiness.CredentialStatus, error)
}

// ReportAppleBusinessCredentialExpiry observes the key's custody expiry,
// records it as the key's current expiry, and emits at most one
// MDMCredentialExpiring notification per (expiry, window) on the shared
// 60/30/14/7-day and expired schedule. An expired key still reports its
// expiry, so it reaches the expired window.
//
// When custody cannot be read (missing or unreadable file, wrong version,
// malformed key) nothing new is observed, but the alarm still escalates on
// the last stored expiry, exactly as the TLS chain alarm does. The read error
// is returned so the caller logs its class; it never carries custody content.
func ReportAppleBusinessCredentialExpiry(ctx context.Context, pool *pgxpool.Pool, source AppleBusinessCredentialSource, publisher Publisher) (bool, error) {
	if ctx == nil || pool == nil || source == nil || publisher == nil {
		return false, ErrInvalid
	}
	readCtx, cancel := context.WithTimeout(ctx, appleBusinessReadTimeout)
	status, readErr := source.CredentialStatus(readCtx)
	cancel()
	if errors.Is(readErr, applebusiness.ErrCredentialExpired) {
		readErr = nil
	}
	if readErr == nil && status.ExpiresAt.IsZero() {
		readErr = ErrInvalid
	}
	observed := status.ExpiresAt.UTC().Truncate(time.Microsecond)
	recorded := false
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		expiresAt := observed
		if readErr == nil {
			if _, err := tx.Exec(ctx, `INSERT INTO apple_business_credential_observations(singleton,expires_at,observed_at) VALUES(true,$1,$2) ON CONFLICT (singleton) DO UPDATE SET expires_at=EXCLUDED.expires_at,observed_at=EXCLUDED.observed_at`, expiresAt, now.UTC()); err != nil {
				return err
			}
		} else {
			err := tx.QueryRow(ctx, `SELECT expires_at FROM apple_business_credential_observations WHERE singleton`).Scan(&expiresAt)
			if errors.Is(err, pgx.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			expiresAt = expiresAt.UTC()
		}
		window, alarming := WindowAt(now, expiresAt)
		if !alarming {
			return nil
		}
		id, claimed, err := Claim(ctx, tx, KindAppleBusinessAPI, expiresAt, window, now)
		if err != nil || !claimed {
			return err
		}
		if err := publisher.PublishInTx(ctx, tx, notification.MDMCredentialExpiring, id.String()); err != nil {
			return err
		}
		recorded = true
		return nil
	})
	if err != nil {
		return false, errors.Join(readErr, &tlsReportDatabaseError{err})
	}
	return recorded, readErr
}

// ClassifyAppleBusinessFailure maps an error from
// ReportAppleBusinessCredentialExpiry onto the closed vocabulary without
// reading error text.
func ClassifyAppleBusinessFailure(err error) FailureCause {
	var databaseError *tlsReportDatabaseError
	if errors.As(err, &databaseError) {
		cause := ClassifyADEFailure(databaseError.error)
		if cause == FailureCauseOther {
			return FailureCauseDatabase
		}
		return cause
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureCauseDeadline
	}
	if errors.Is(err, applebusiness.ErrCredentialUnavailable) || errors.Is(err, applebusiness.ErrCredentialInvalid) {
		return FailureCauseCustodyUnavailable
	}
	return ClassifyADEFailure(err)
}
