package ade

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Replacing the instance ADE token row fires the fragment 1034 credential
// clear, which updates mdm_enrolments.ade on every active ADE bridge's
// enrolment. ADE check-ins and SCEP issuance lock their enrolment rows before
// the ADE credential locks (envelope, onboarding lock, head, token row), so a
// token writer takes those enrolment rows before its own credential locks:
// lockADEEligibilityEnrolments(wait) first, then CompareResources, then
// lockADEEligibilityEnrolments(nowait) just before the token row write
// (BMC-0338). Under the onboarding lock no activation can add a row to the
// set, so the second call only meets rows added before the lock was taken;
// it never waits, so it cannot close a cycle, and a row another transaction
// still holds makes the write refuse as stale rather than deadlock.
//
// The schema-owned clear set is shared with the trigger. Its first observation
// may become stale before CompareResources; the NOWAIT call observes the locked
// token OLD image and adds any missing rows or refuses as stale. Thus a renewal
// does not lock enrolments it cannot clear, without waiting on a newly discovered
// row behind the credential prefix. No Go writer duplicates the renewal branch.
type adeEligibilityReplacement struct {
	server, org string
}

const adeEligibilityEnrolments = `SELECT enrolment.id FROM mdm_enrolments enrolment
 JOIN mdm_ade_eligibility_clear_set(
   (SELECT token FROM mdm_instance_credentials token WHERE credential_kind='ade-token'),
   'ade-token',$1,$2,NULLIF($3,'')) affected ON affected.enrolment_id=enrolment.id
 ORDER BY enrolment.id FOR NO KEY UPDATE OF enrolment`

func lockADEEligibilityEnrolments(ctx context.Context, tx pgx.Tx, replacement adeEligibilityReplacement, wait bool) error {
	// Observation only: a catalogue without the bridge ledger (an older schema
	// under a migration harness) has no active bridge, so nothing to clear.
	var ledger bool
	if tx.QueryRow(ctx, `SELECT to_regclass('public.mdm_ade_enrolment_bridges') IS NOT NULL`).Scan(&ledger) != nil {
		return ErrCustodyUnavailable
	}
	if !ledger {
		return nil
	}
	query := adeEligibilityEnrolments
	args := []any{TokenCustodyReference, replacement.server, replacement.org}
	if !wait {
		query += ` NOWAIT`
	}
	rows, err := tx.Query(ctx, query, args...)
	if err == nil {
		for rows.Next() {
		}
		rows.Close()
		err = rows.Err()
	}
	var pg *pgconn.PgError
	switch {
	case err == nil:
		return nil
	case !wait && errors.As(err, &pg) && pg.Code == "55P03":
		return ErrStaleImport
	default:
		return ErrCustodyUnavailable
	}
}
