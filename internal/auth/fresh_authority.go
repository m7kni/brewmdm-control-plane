package auth

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// RequireFreshOIDCDeviceErasureSession checks only retired app-data erasure
// authority, never MDM command authority. It requires a built-in Owner or
// Admin and proof on the exact general OIDC session. The user and session
// remain locked until the caller's transaction ends.
func RequireFreshOIDCDeviceErasureSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	if ctx == nil {
		return ErrSessionUnavailable
	}
	if _, delegated := AdmittedAgent(ctx); delegated {
		return ErrSessionUnavailable
	}
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, LockUpdate)
	if err != nil {
		return err
	}
	erasureAllowed := false
	for _, assignment := range principal.Assignments {
		if assignment.ID != uuid.Nil && authz.CanEraseDeviceData(assignment.Role) {
			erasureAllowed = true
			break
		}
	}
	if !erasureAllowed {
		return ErrSessionUnavailable
	}
	if !freshEnough(ctx, true, principal.oidc.provedAt, principal.observedAt) {
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessOutsideWindow)
	}
	return nil
}

// RequireNativeAdministrativeSession locks a live Owner or Admin browser session.
func RequireNativeAdministrativeSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireAdministrativeSession(ctx, tx, userID, sessionID, now, false, LockUpdate)
}

// RequireFreshNativeAdministrativeSession also requires fresh provider proof.
func RequireFreshNativeAdministrativeSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return RequireFreshOIDCAdministrativeSession(ctx, tx, userID, sessionID, now)
}

// RequireFreshOIDCAdministrativeSession locks an Owner or Admin and their confirmed session.
func RequireFreshOIDCAdministrativeSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireAdministrativeSession(ctx, tx, userID, sessionID, now, true, LockUpdate)
}

// RequireOIDCAdministrativeSessionRead checks a live Owner or Admin in a read snapshot.
func RequireOIDCAdministrativeSessionRead(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireAdministrativeSession(ctx, tx, userID, sessionID, now, false, LockNone)
}

func requireAdministrativeSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, fresh bool, mode LockMode) error {
	if ctx == nil || tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return ErrSessionUnavailable
	}
	if _, delegated := AdmittedAgent(ctx); delegated {
		return ErrSessionUnavailable
	}
	return requirePresetSession(ctx, tx, userID, sessionID, now, fresh, mode, authz.AdministrativePresets())
}

// RequireFreshNativeOwnerSession is the Owner step-up check (#1550): a live
// general session of an active Owner whose identity-provider proof is inside
// authz.FreshnessWindow. The user and session rows stay locked in the caller's
// transaction, so a concurrent disable or revocation either follows the
// authorised operation or makes this check fail closed. Its name predates the
// retirement of the native Owner credential (#1670).
//
// Every refusal is ErrSessionUnavailable to the caller; the condition that
// refused is recorded and carried as a closed cause (see freshSessionRefusal).
func RequireFreshNativeOwnerSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireNativeOwnerSession(ctx, tx, userID, sessionID, now, true)
}

// RequireNativeOwnerSession is the routine Owner check (#1550):
// RequireFreshNativeOwnerSession on the normal signed-in session, at any proof
// age.
func RequireNativeOwnerSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	return requireNativeOwnerSession(ctx, tx, userID, sessionID, now, false)
}

// RequireFreshOIDCOwnerSession requires the current built-in Owner and fresh
// proof on this exact general OIDC session.
func RequireFreshOIDCOwnerSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	if ctx == nil || tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return ErrSessionUnavailable
	}
	return requireOIDCOwnerSession(ctx, tx, userID, sessionID, now, true, LockUpdate)
}

// RequireOIDCOwnerSessionRead checks the current built-in Owner on a live OIDC
// session without row locks, for a read-only route that must not queue behind
// or block a session or user write. Writes use RequireFreshOIDCOwnerSession.
func RequireOIDCOwnerSessionRead(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time) error {
	if ctx == nil || tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return ErrSessionUnavailable
	}
	return requireOIDCOwnerSession(ctx, tx, userID, sessionID, now, false, LockNone)
}

// requireOIDCOwnerSession is the structural Owner check: a live OIDC session of an Owner, with its user and session rows
// locked unless mode is LockNone, and for a step-up its identity-provider proof
// inside the window.
func requireOIDCOwnerSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, fresh bool, mode LockMode) error {
	return requirePresetSession(ctx, tx, userID, sessionID, now, fresh, mode, []authz.Role{authz.Owner})
}

func requirePresetSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, fresh bool, mode LockMode, presets []authz.Role) error {
	principal, err := ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, mode)
	switch {
	case err != nil:
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessPrincipalUnresolved)
	case !principal.HasPreset(presets):
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessRoleNotOwner)
	case !freshEnough(ctx, fresh, principal.oidc.provedAt, principal.observedAt):
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessOutsideWindow)
	}
	return nil
}

func requireNativeOwnerSession(ctx context.Context, tx pgx.Tx, userID, sessionID uuid.UUID, now time.Time, fresh bool) error {
	if tx == nil || userID == uuid.Nil || sessionID == uuid.Nil || now.IsZero() {
		return freshSessionRefusal(ctx, obs.CauseSessionFreshnessInputInvalid)
	}
	return requireOIDCOwnerSession(ctx, tx, userID, sessionID, now, fresh, LockUpdate)
}
