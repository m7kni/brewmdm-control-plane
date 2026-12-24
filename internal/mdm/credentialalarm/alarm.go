// Package credentialalarm owns the instance-credential expiry alarm schedule
// (BMC-0180): 60, 30, 14 and 7 days before expiry, then expired. Each
// (credential, expiry instant, window) alarms exactly once through a durable
// claim; a renewed credential has a new expiry instant and alarms afresh.
// Claims carry no credential material, account hint or custody coordinate.
package credentialalarm

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrInvalid = errors.New("MDM credential expiry alarm is invalid")

type Kind string

const (
	KindPushCertificate Kind = "push-certificate"
	KindADEToken        Kind = "ade-token"
	// KindTLSChain is the TLS certificate chain the public origins present.
	KindTLSChain Kind = "tls-chain"
	// KindAppleBusinessAPI is the customer's Apple Business API key, by its
	// configured custody expiry (#367).
	KindAppleBusinessAPI Kind = "apple-business-api"
	// KindAppsBooksToken is an Apps and Books location token, by its active
	// custody record (#328).
	KindAppsBooksToken Kind = "apps-and-books-token" // #nosec G101 -- a credential kind name, not a credential.
)

type Window string

const (
	Window60      Window = "60d"
	Window30      Window = "30d"
	Window14      Window = "14d"
	Window7       Window = "7d"
	WindowExpired Window = "expired"
)

// schedule is ordered nearest-first so the first boundary already reached is
// the narrowest open window.
var schedule = []struct {
	days   int
	window Window
}{{7, Window7}, {14, Window14}, {30, Window30}, {60, Window60}}

// WindowAt places now on the schedule for a credential expiring at expiresAt.
// Each boundary is inclusive: exactly 60 days before expiry is the 60-day
// window, and the expiry instant itself is expired. Beyond 60 days there is
// no alarm.
func WindowAt(now, expiresAt time.Time) (Window, bool) {
	if now.IsZero() || expiresAt.IsZero() {
		return "", false
	}
	if !now.Before(expiresAt) {
		return WindowExpired, true
	}
	for _, step := range schedule {
		if !now.Before(expiresAt.Add(-time.Duration(step.days) * 24 * time.Hour)) {
			return step.window, true
		}
	}
	return "", false
}

// WindowForDays maps a custody projection's window (days, expired) onto the
// shared schedule. Only the four documented thresholds are accepted.
func WindowForDays(days int, expired bool) (Window, bool) {
	if expired {
		return WindowExpired, true
	}
	for _, step := range schedule {
		if step.days == days {
			return step.window, true
		}
	}
	return "", false
}

func (w Window) valid() bool {
	switch w {
	case Window60, Window30, Window14, Window7, WindowExpired:
		return true
	}
	return false
}

func (k Kind) valid() bool {
	return k == KindPushCertificate || k == KindADEToken || k == KindTLSChain || k == KindAppleBusinessAPI || k == KindAppsBooksToken
}

// Claim records the alarm for (kind, expiresAt, window) inside the caller's
// transaction. Only the first claim returns true and the new alarm ID; the
// caller emits its notification in the same transaction, so a claim and its
// notification commit or roll back together.
func Claim(ctx context.Context, tx pgx.Tx, kind Kind, expiresAt time.Time, window Window, recordedAt time.Time) (uuid.UUID, bool, error) {
	if ctx == nil || tx == nil || !kind.valid() || !window.valid() || expiresAt.IsZero() || recordedAt.IsZero() {
		return uuid.Nil, false, ErrInvalid
	}
	id := uuid.New()
	// Store the expiry at the credential row's own microsecond projection
	// (truncation, as ADE custody records it) so the console read can match
	// a claim to the credential's current expiry exactly.
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_credential_expiry_alarms(id,credential_kind,expires_at,alarm_window,recorded_at) VALUES($1,$2,$3,$4,$5) ON CONFLICT (credential_kind,expires_at,alarm_window) DO NOTHING`, id, string(kind), expiresAt.UTC().Truncate(time.Microsecond), string(window), recordedAt.UTC())
	if err != nil {
		return uuid.Nil, false, err
	}
	if tag.RowsAffected() == 0 {
		return uuid.Nil, false, nil
	}
	return id, true, nil
}
