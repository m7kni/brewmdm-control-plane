package oidc

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// StepUpCancellation is the bounded result of trying to cancel one attempt.
type StepUpCancellation string

const (
	StepUpCancellationConfirmed StepUpCancellation = "cancelled"
	StepUpAlreadySettled        StepUpCancellation = "already-settled"
)

var errStepUpAttemptUnavailable = errors.New("oidc: step-up attempt unavailable")

// CancelStepUp cancels one attempt for the general browser session already
// authorised with its CSRF pair. The reference only selects an attempt; it
// does not replace the session or confer callback authority.
func (service *Service) CancelStepUp(ctx context.Context, userID, sessionID, attemptRef uuid.UUID) (StepUpCancellation, error) {
	if service == nil || service.pool == nil || userID == uuid.Nil || sessionID == uuid.Nil || attemptRef == uuid.Nil {
		return "", errStepUpAttemptUnavailable
	}
	var result StepUpCancellation
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		attempt, err := lockStepUpAttempt(ctx, tx, attemptRef, sessionID)
		if err != nil {
			return err
		}
		var identityID uuid.UUID
		err = tx.QueryRow(ctx, `SELECT identity.id
FROM sessions AS session
JOIN oidc_identities AS identity ON identity.id = session.oidc_identity_id AND identity.user_id = session.user_id
JOIN oidc_connections AS connection ON connection.id = identity.connection_id AND connection.issuer = identity.issuer
WHERE session.id = $1 AND session.user_id = $2 AND identity.connection_id = $3
  AND identity.state = 'active' AND connection.state = 'active'`, sessionID, userID, attempt.connectionID).Scan(&identityID)
		if errors.Is(err, pgx.ErrNoRows) {
			return errStepUpAttemptUnavailable
		}
		if err != nil {
			return err
		}
		_, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, userID, sessionID, identityID)
		if errors.Is(err, auth.ErrSessionUnavailable) || err == nil && !attempt.expiresAt.After(now) {
			return errStepUpAttemptUnavailable
		}
		if err != nil {
			return err
		}
		switch attempt.outcome {
		case "completed":
			result = StepUpAlreadySettled
		case "cancelled":
			result = StepUpCancellationConfirmed
		case "":
			if err := setStepUpOutcome(ctx, tx, attemptRef, "cancelled"); err != nil {
				return err
			}
			result = StepUpCancellationConfirmed
		default:
			return errStepUpAttemptUnavailable
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return result, nil
}

type stepUpAttemptState struct {
	connectionID uuid.UUID
	expiresAt    time.Time
	outcome      string
	claimed      bool
}

// lockStepUpAttempt is shared by cancellation and both final callback paths.
// When needed, connection, selector, identity and user locks precede the
// attempt; the session lock follows it. Cancel takes just attempt and session.
func lockStepUpAttempt(ctx context.Context, tx pgx.Tx, attemptRef, sessionID uuid.UUID) (stepUpAttemptState, error) {
	var attempt stepUpAttemptState
	err := tx.QueryRow(ctx, `SELECT connection_id, expires_at, coalesce(step_up_outcome, ''), consumed_at IS NOT NULL
FROM oidc_authorization_attempts WHERE id = $1 AND step_up_session_id = $2 FOR UPDATE`, attemptRef, sessionID).
		Scan(&attempt.connectionID, &attempt.expiresAt, &attempt.outcome, &attempt.claimed)
	if errors.Is(err, pgx.ErrNoRows) {
		return stepUpAttemptState{}, errStepUpAttemptUnavailable
	}
	return attempt, err
}

// lockStepUpCompletion gates every effect of a verified callback, including
// a protected Owner's verified negative. Provider I/O has already finished.
func lockStepUpCompletion(ctx context.Context, tx pgx.Tx, claimed claimedAuthorization, identity lockedOIDCIdentity, sessionID uuid.UUID) (time.Time, error) {
	attempt, err := lockStepUpAttempt(ctx, tx, claimed.attemptID, sessionID)
	if err != nil || attempt.connectionID != claimed.connectionID || !attempt.claimed || attempt.outcome != "" {
		return time.Time{}, unavailable(obs.CauseAttemptNotFound)
	}
	generation, now, err := auth.LockLiveIdentityProviderSessionTx(ctx, tx, identity.userID, sessionID, identity.identityID)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return time.Time{}, unavailable(obs.CauseStepUpIdentityMismatch)
	}
	if err != nil {
		return time.Time{}, unavailable(obs.CauseStepUpProofUpdateFailed)
	}
	if claimed.stepUpProofGeneration == nil || *claimed.stepUpProofGeneration != generation {
		return time.Time{}, unavailable(obs.CauseStepUpElevationEnded)
	}
	if !attempt.expiresAt.After(now) {
		return time.Time{}, unavailable(obs.CauseAttemptNotFound)
	}
	return now, nil
}

func setStepUpOutcome(ctx context.Context, tx pgx.Tx, attemptRef uuid.UUID, outcome string) error {
	result, err := tx.Exec(ctx, `UPDATE oidc_authorization_attempts SET step_up_outcome = $2 WHERE id = $1 AND step_up_outcome IS NULL`, attemptRef, outcome)
	if err != nil || result.RowsAffected() != 1 {
		return unavailable(obs.CauseAttemptPersistFailed)
	}
	return nil
}
