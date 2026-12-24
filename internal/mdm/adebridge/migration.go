package adebridge

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// prepareMigration runs only for a fresh Authenticate, before any native
// enrolment or authentication generation changes. The ADE assignment is
// fenced, and the channel and its candidate lineages are already locked.
func prepareMigration(ctx context.Context, tx pgx.Tx, o origin, e assignmentEvidence) error {
	if e.observation.MigrationDeadline == nil {
		return nil
	}
	var candidate *uuid.UUID
	err := tx.QueryRow(ctx, `
		SELECT id FROM mdm_enrolments
		WHERE device_channel_id=$1 AND normalised_id=$1 AND user_channel_id IS NULL AND enrolment_type='device'`, o.udid).Scan(&candidate)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	// A same-channel row is not proof of lineage. Without proof, record no
	// predecessor and leave admission to the ordinary enrolment checks.
	var predecessor *uuid.UUID
	if candidate != nil {
		// This is the exact destination bridge and current native generation,
		// not a search for an enrolment by serial. Checked-out bridges can
		// retain continuity too, but only if this is still their generation.
		var proven bool
		if tx.QueryRow(ctx, `SELECT count(*)=1
			FROM mdm_ade_enrolment_bridges b
			JOIN mdm_ade_bridge_authentications a USING (challenge_sha256)
			JOIN mdm_devices d ON d.device_channel_id=a.device_channel_id AND d.authentication_generation=a.authentication_generation
			JOIN mdm_enrolments n ON n.id=b.actual_enrolment_id AND n.device_channel_id=d.device_channel_id
			WHERE b.challenge_sha256<>$1 AND b.server_id=$2 AND b.serial_number=$3 AND b.claimed_udid=$4
			  AND b.device_channel_id=$4 AND b.actual_enrolment_id=$5
			  AND ((b.state='active' AND n.enabled AND NOT n.checked_out) OR (b.state='checked-out' AND n.checked_out AND NOT n.enabled))`,
			o.challenge[:], o.server, o.serial, o.udid, *candidate).Scan(&proven) != nil {
			return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
		}
		if proven {
			predecessor = candidate
		}
	}
	if _, err = tx.Exec(ctx, `INSERT INTO mdm_ade_managed_migrations(challenge_sha256,apple_deadline,predecessor_enrolment_id) VALUES($1,$2,$3)`,
		o.challenge[:], *e.observation.MigrationDeadline, predecessor); err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	return nil
}

// activateMigration binds the migration marker to the actual TokenUpdate
// upsert and to the generation proved by the bridge's bound Authenticate.
// An Apple deadline that merely elapses is still a marker, not a hold timeout.
func activateMigration(ctx context.Context, tx pgx.Tx, o origin, e assignmentEvidence, generation, enrolment uuid.UUID, now time.Time) error {
	var prepared bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_managed_migrations WHERE challenge_sha256=$1)`, o.challenge[:]).Scan(&prepared); err != nil {
		return refused(obs.CauseADEEnrolBridgeStateUnavailable)
	}
	if !prepared && e.observation.MigrationDeadline == nil {
		return nil
	}
	if !prepared || e.observation.MigrationDeadline == nil {
		return refused(obs.CauseADEEnrolBridgeAssignmentEvidence)
	}
	result, err := tx.Exec(ctx, `UPDATE mdm_ade_managed_migrations
		SET apple_deadline=$2, authentication_generation=$3, enrolment_id=$4, activated_at=$5
		WHERE challenge_sha256=$1 AND enrolment_id IS NULL
		  AND (predecessor_enrolment_id IS NULL OR predecessor_enrolment_id=$4)`,
		o.challenge[:], *e.observation.MigrationDeadline, generation, enrolment, now)
	if err != nil || result.RowsAffected() != 1 {
		return refused(obs.CauseADEEnrolBridgeLifecycleMismatch)
	}
	return nil
}
