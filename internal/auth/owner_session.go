package auth

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

var ErrOwnerSessionUnavailable = errors.New("owner session is unavailable")
var ErrOwnerSessionForbidden = errors.New("owner session is forbidden")

// RequireOwnerSession locks and verifies an active general Owner session inside
// the caller's mutation transaction.
func RequireOwnerSession(ctx context.Context, tx pgx.Tx, userID, sessionID string) error {
	return lockPresetSession(ctx, tx, userID, sessionID, []authz.Role{authz.Owner})
}

// RequireAdministrativeSession is the Owner or Admin equivalent of RequireOwnerSession.
// It returns the same refusal errors so callers can distinguish an ended session.
func RequireAdministrativeSession(ctx context.Context, tx pgx.Tx, userID, sessionID string) error {
	if ctx == nil {
		return ErrOwnerSessionUnavailable
	}
	if _, delegated := AdmittedAgent(ctx); delegated {
		return ErrOwnerSessionUnavailable
	}
	return lockPresetSession(ctx, tx, userID, sessionID, authz.AdministrativePresets())
}

func lockPresetSession(ctx context.Context, tx pgx.Tx, userID, sessionID string, presets []authz.Role) error {
	user, err := canonicalid.Read(userID)
	if err != nil {
		return ErrOwnerSessionUnavailable
	}
	session, err := canonicalid.Read(sessionID)
	if err != nil {
		return ErrOwnerSessionUnavailable
	}
	if tx == nil {
		return ErrOwnerSessionUnavailable
	}
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, user, session, now, LockUpdate)
	if errors.Is(err, ErrSessionUnavailable) {
		return ErrOwnerSessionUnavailable
	}
	if err != nil {
		return err
	}
	if !principal.HasPreset(presets) {
		return ErrOwnerSessionForbidden
	}
	return nil
}
