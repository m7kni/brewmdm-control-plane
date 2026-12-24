package mdm

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// CurrentMigrationRelease reads the destination receipt for the current
// authentication generation. The caller holds the enrolment lock. An ordinary
// enrolment has no receipt; an already decided migration must not re-arm.
func CurrentMigrationRelease(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (generation uuid.UUID, decided bool, err error) {
	err = tx.QueryRow(ctx, `SELECT m.authentication_generation,m.released_at IS NOT NULL
		FROM mdm_ade_managed_migrations m
		JOIN mdm_enrolments e ON e.id=m.enrolment_id
		JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=m.authentication_generation
		WHERE e.id=$1`, enrolment).Scan(&generation, &decided)
	if errors.Is(err, pgx.ErrNoRows) {
		err = nil
	}
	return generation, decided, err
}
