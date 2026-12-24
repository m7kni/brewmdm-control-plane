package mdm

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// An Apps and Books reservation blocks removal by serial, not enrolment. A
// release can be prepared under a previous enrolment's lifecycle lock. Only
// new reservations need a fence: prepared and pending jobs already block,
// including while being settled into uncertain licence state.
const appLicenceKey = `hashtextextended('brewmdm.apps-books.reservation/v1:' || serial,0)`

// LockAppLicenceReservations runs after the unit lock, before inserting jobs.
// Independent job writers may share the same reservation fence.
func LockAppLicenceReservations(ctx context.Context, tx pgx.Tx, serials []string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock_shared(key) FROM (
 SELECT DISTINCT `+appLicenceKey+` AS key FROM unnest($1::text[]) AS target(serial) ORDER BY key) ordered`, serials)
	return err
}

// LockAppLicenceDelivery excludes new reservations for just this serial
// through the poll commit. The poll takes no unit lock after this fence.
func LockAppLicenceDelivery(ctx context.Context, tx pgx.Tx, serial string) error {
	if serial == "" {
		return nil
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(`+appLicenceKey+`) FROM (SELECT $1::text AS serial) target`, serial)
	return err
}
