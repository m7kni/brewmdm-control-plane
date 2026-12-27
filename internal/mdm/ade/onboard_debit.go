package ade

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// checkValidationDebitKey refuses any use of an unauthenticated or
// unaccounted retained key, including retained preview replay.
func checkValidationDebitKey(ctx context.Context, tx pgx.Tx, intent onboardingIntent, key onboardingKeyPayload) error {
	if !canonicalid.Valid(key.KeyID) || key.KeyID != intent.KeyID || key.InstanceID != intent.InstanceID || key.CertificateDigest != intent.CertificateDigest || !validDigest(key.PublicKeyDigest) {
		return ErrCustodyUnavailable
	}
	var legacyUnknown bool
	if tx.QueryRow(ctx, `SELECT validate_budget_preexisting AND EXISTS(
		SELECT 1 FROM mdm_ade_onboarding_attempts WHERE attempt_kind='validate' AND validate_key_id IS NULL
	) FROM mdm_ade_onboarding_key_custody WHERE key_id=$1`, key.KeyID).Scan(&legacyUnknown) != nil || legacyUnknown {
		// A pre-debit admission cannot be assigned to an authenticated key.
		// Only keys that existed at cutover can have this unknown history.
		return ErrCustodyUnavailable
	}
	return nil
}

// appendValidationDebit runs after lockedPending and checkValidationDebitKey.
// The advisory transaction lock covers the checks and append across workers.
// This method does not grant permission to parse: only Commit does.
func (s *OnboardingService) appendValidationDebit(ctx context.Context, tx pgx.Tx, now time.Time, intent onboardingIntent) error {
	var count int
	if tx.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_attempts WHERE validate_key_id=$1`, intent.KeyID).Scan(&count) != nil {
		return ErrCustodyUnavailable
	}
	if count >= s.limits.ValidationsPerKey {
		return ErrOnboardingRateLimited
	}
	if tx.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_attempts WHERE attempt_kind='validate' AND attempted_at>$1`, now.Add(-time.Hour)).Scan(&count) != nil {
		return ErrCustodyUnavailable
	}
	if count >= s.limits.ValidationsPerHour {
		return ErrOnboardingRateLimited
	}
	if tx.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_attempts WHERE attempt_kind='validate' AND session_id=$1 AND attempted_at>$2`, intent.SessionID, now.Add(-time.Minute)).Scan(&count) != nil {
		return ErrCustodyUnavailable
	}
	if count >= s.limits.ValidationsPerMinute {
		return ErrOnboardingRateLimited
	}
	// Require a durable acknowledgement even if the pool normally commits
	// asynchronously. Unknown acknowledgement is refused by the outer owner.
	if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = on`); err != nil {
		return ErrCustodyUnavailable
	}
	// The schema accepts this exact v1 policy only. A worker with a different
	// lifetime cap cannot insert a debit and cannot enter the upload parser.
	policy := digest([]byte("v1:" + strconv.Itoa(s.limits.ValidationsPerKey)))
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_ade_onboarding_attempts(attempt_kind,session_id,validate_key_id,validate_policy) VALUES('validate',$1,$2,$3)`, intent.SessionID, intent.KeyID, policy); err != nil {
		return ErrCustodyUnavailable
	}
	return nil
}
