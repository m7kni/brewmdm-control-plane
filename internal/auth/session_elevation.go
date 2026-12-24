package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Elevated mode ("sudo mode", #1550 AC7). After a step-up the session holds a
// fresh proof for authz.FreshnessWindow; during that window every step-up
// action, key reveals included, runs without asking again. The console shows
// the window in its sidebar and can end it early.

// StepUpMethod names how a session steps up in place.
type StepUpMethod string

const (
	StepUpMethodIdentityProvider StepUpMethod = "identity-provider"
	StepUpMethodNone             StepUpMethod = "none"
)

// SessionElevation is a session's step-up state. ElevatedUntil is set only
// while the proof is inside the window.
type SessionElevation struct {
	Method        StepUpMethod
	ElevatedUntil *time.Time
	Window        time.Duration
}

// SessionElevation reads the step-up state of the general session the paired
// browser credentials name.
func (store *Store) SessionElevation(ctx context.Context, sessionToken, csrfToken []byte) (SessionElevation, error) {
	return store.elevation(ctx, sessionToken, csrfToken, false)
}

// EndSessionElevation ends the session's elevated mode now: its proof is moved
// back to the edge of the window, so the next step-up action asks again, and
// its proof generation advances, so a step-up begun earlier cannot reopen it. The
// session itself, its cookies and its lifetimes are unchanged. Ending a window
// that was open appends session.elevation.ended in the same transaction; a
// window that had already closed is left alone and records nothing.
func (store *Store) EndSessionElevation(ctx context.Context, sessionToken, csrfToken []byte) (SessionElevation, error) {
	return store.elevation(ctx, sessionToken, csrfToken, true)
}

func (store *Store) elevation(ctx context.Context, sessionToken, csrfToken []byte, end bool) (SessionElevation, error) {
	if store == nil || store.pool == nil || end && store.auditor == nil {
		return SessionElevation{}, ErrSessionUnavailable
	}
	// Reading the sidebar's status, including from other tabs, and ending
	// elevation must not count as activity that extends the browser session.
	session, err := store.AuthorizeSession(WithoutSessionRenewal(ctx), sessionToken, csrfToken, GeneralSession)
	if err != nil {
		return SessionElevation{}, err
	}
	sessionID, err := canonicalid.Read(session.ID)
	if err != nil || session.Scope != GeneralSession {
		return SessionElevation{}, ErrSessionUnavailable
	}
	var result SessionElevation
	err = storepkg.WithTx(ctx, store.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var userID uuid.UUID
		var freshAt, idleExpiresAt, absoluteExpiresAt time.Time
		var identityProvider bool
		err := tx.QueryRow(ctx, `SELECT user_id, fresh_at, idle_expires_at, absolute_expires_at, oidc_identity_id IS NOT NULL
FROM sessions
WHERE id = $1 AND scope = 'general' AND revoked_at IS NULL
FOR UPDATE`, sessionID).Scan(&userID, &freshAt, &idleExpiresAt, &absoluteExpiresAt, &identityProvider)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrSessionUnavailable
		}
		if err != nil {
			return err
		}
		// Judge by database time read after the row lock. A step-up or another
		// End now may have committed while this waited, and its time is later
		// than any read before the wait: the first would look like a proof from
		// the future, the second like a window still open.
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if !idleExpiresAt.After(now) || !absoluteExpiresAt.After(now) {
			return ErrSessionUnavailable
		}
		if end {
			// An identity-provider step-up begun before now is obsolete,
			// whatever the window's state: its callback cannot reopen it.
			if _, err := tx.Exec(ctx, `UPDATE sessions SET proof_generation = proof_generation + 1 WHERE id = $1`, sessionID); err != nil {
				return err
			}
		}
		if end && authz.IsFresh(freshAt.UTC(), now) {
			freshAt = now.Add(-authz.FreshnessWindow)
			if _, err := tx.Exec(ctx, `UPDATE sessions SET fresh_at = $2 WHERE id = $1`, sessionID, freshAt); err != nil {
				return err
			}
			entry, err := audit.NewSessionElevationEnded(userID, sessionID, now)
			if err != nil {
				return err
			}
			if err := store.auditor.Append(ctx, tx, entry); err != nil {
				return fmt.Errorf("append session elevation audit event: %w", err)
			}
		}
		result = SessionElevation{Method: StepUpMethodNone, Window: authz.FreshnessWindow}
		if identityProvider {
			result.Method = StepUpMethodIdentityProvider
		}
		if authz.IsFresh(freshAt.UTC(), now) {
			// The window never outlives the session's own lifetimes.
			until := freshAt.UTC().Add(authz.FreshnessWindow)
			for _, lifetime := range []time.Time{session.IdleExpiresAt, session.ExpiresAt} {
				if !lifetime.IsZero() && lifetime.Before(until) {
					until = lifetime.UTC()
				}
			}
			result.ElevatedUntil = &until
		}
		return nil
	})
	return result, err
}
