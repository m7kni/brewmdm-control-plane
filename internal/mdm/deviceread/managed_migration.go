package deviceread

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EnrolmentManagedMigration says how a device that moved here by Apple's
// managed migration was let past Setup Assistant. ReleaseOutcome is null while
// the device is held, "ready" when it was released with its setup complete and
// "incomplete" when the hold reached its limit first.
type EnrolmentManagedMigration struct {
	MovedAt        time.Time  `json:"movedAt"`
	ReleaseOutcome *string    `json:"releaseOutcome"`
	ReleasedAt     *time.Time `json:"releasedAt"`
}

// readEnrolmentManagedMigration returns nil when the current enrolment did not
// arrive by managed migration. A device that enrolled again since has a new
// authentication generation, so an earlier migration is not reported for it.
func readEnrolmentManagedMigration(ctx context.Context, tx pgx.Tx, id uuid.UUID) (*EnrolmentManagedMigration, error) {
	var migration EnrolmentManagedMigration
	err := tx.QueryRow(ctx, `SELECT m.activated_at,m.release_outcome,m.released_at
FROM mdm_ade_managed_migrations m
JOIN mdm_enrolments e ON e.id=m.enrolment_id
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=m.authentication_generation
WHERE e.id=$1`, id).Scan(&migration.MovedAt, &migration.ReleaseOutcome, &migration.ReleasedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	migration.MovedAt = migration.MovedAt.UTC()
	if migration.ReleasedAt != nil {
		released := migration.ReleasedAt.UTC()
		migration.ReleasedAt = &released
	}
	return &migration, nil
}
