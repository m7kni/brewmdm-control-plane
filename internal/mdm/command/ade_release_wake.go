package command

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// ADEReleaseWake identifies the exact release queue row and authentication
// that lost a wake. Discovery can pass this hint but cannot authorise repair.
type ADEReleaseWake struct {
	QueueID, Generation uuid.UUID
}

const currentADEMigrationJoinSQL = `LEFT JOIN mdm_ade_managed_migrations m
	ON m.enrolment_id=e.id AND m.authentication_generation=d.authentication_generation`

// ADEMigrationTimeoutReleaseSQL recognises the one DeviceConfigured command
// committed by a migration timeout. Use it only after joining m on the current
// enrolment and device generation and checking the current waiting state. c is
// the command on the candidate queue row. A ready release is not a timeout.
const ADEMigrationTimeoutReleaseSQL = `m.release_outcome='incomplete' AND m.release_command_uuid::text=c.command_uuid`

// Ordinary polls still use their existing hold rules, including legacy NULL
// generations. Repair needs a positive witness for the current generation.
const currentADEHoldSQL = `FROM mdm_enrolments e
	JOIN mdm_setup_assistant_states s ON s.enrolment_id=e.id
	JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
	JOIN mdm_enrolment_queue q ON q.enrolment_id=e.id
	JOIN mdm_commands c ON c.id=q.command_id
	` + currentADEMigrationJoinSQL

const currentADEReleaseSQL = `e.id=$1 AND e.ade AND e.enabled AND NOT e.checked_out
	AND e.user_channel_id IS NULL AND e.enrolment_type='device'
	AND s.awaiting_configuration AND s.hold_started_at IS NOT NULL
	AND s.hold_authentication_generation=d.authentication_generation
	AND q.state='queued' AND q.attempts=0`

// Only the real requeue and deletion in this poll transaction can arm a
// repair. Keep a spent row until its queue entry goes away.
func armADEReleaseWakeRepair(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, deferred pgtype.UUID, now time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_ade_release_wake_repairs (queue_id,authentication_generation)
		SELECT q.id,d.authentication_generation `+currentADEHoldSQL+`
		WHERE `+currentADEReleaseSQL+` AND q.id<>$2 AND c.request_type=$3
		  AND c.expires_at>$4 AND ((m.enrolment_id IS NULL AND s.hold_started_at>$5)
		    OR (`+ADEMigrationTimeoutReleaseSQL+`))
		ON CONFLICT (queue_id) DO NOTHING`, enrolment, deferred, mdm.DeviceConfiguredRequestType, now, ordinaryHoldCutoff(now))
	return err
}

func pendingADEReleaseWake(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, exact uuid.UUID, at time.Time) (hint ADEReleaseWake, now time.Time, err error) {
	err = tx.QueryRow(ctx, `SELECT q.id,r.authentication_generation,decision.at `+currentADEHoldSQL+`
		JOIN mdm_ade_release_wake_repairs r ON r.queue_id=q.id
		CROSS JOIN (SELECT COALESCE($3::timestamptz,statement_timestamp()) AS at) decision
		WHERE `+currentADEReleaseSQL+` AND ($2::uuid IS NULL OR q.id=$2) AND c.request_type=$4 AND c.expires_at>decision.at
		  AND NOT r.spent AND r.authentication_generation=d.authentication_generation
		  AND ((m.enrolment_id IS NULL AND s.hold_started_at<=decision.at-$5::interval)
		    OR (`+ADEMigrationTimeoutReleaseSQL+`))
		ORDER BY q.queue_position LIMIT 1`, enrolment, pgtype.UUID{Bytes: exact, Valid: exact != uuid.Nil},
		pgtype.Timestamptz{Time: at, Valid: !at.IsZero()}, mdm.DeviceConfiguredRequestType,
		pgtype.Interval{Microseconds: mdm.DeviceConfiguredHoldBound.Microseconds(), Valid: true}).Scan(&hint.QueueID, &hint.Generation, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return ADEReleaseWake{}, time.Time{}, nil
	}
	return hint, now, err
}

func releaseLeadsQueue(ctx context.Context, tx pgx.Tx, enrolment, release uuid.UUID, now time.Time, acceptedAt pgtype.Timestamptz) (leads, covered bool, err error) {
	err = tx.QueryRow(ctx, `SELECT head.id=$6 AND head.state='queued',COALESCE(`+rewakeCoversHeadSQL+`,false)
		FROM (`+liveQueueHeadSQL+`) AS head`, enrolment, now, priorityRequestTypes, ordinaryHoldCutoff(now), acceptedAt, release).Scan(&leads, &covered)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, false, nil
	}
	return leads, covered, err
}

func spendADEReleaseWake(ctx context.Context, tx pgx.Tx, hint ADEReleaseWake) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_ade_release_wake_repairs SET spent=true
		WHERE queue_id=$1 AND authentication_generation=$2 AND NOT spent`, hint.QueueID, hint.Generation)
	return err
}

// RepairADEReleaseWake restores an ordinary wake once for a witnessed loss.
// The caller holds the target mutation scope for the enrolment. An existing
// dispatch or covering receipt keeps its own schedule.
func RepairADEReleaseWake(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, discovered ADEReleaseWake) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if discovered.QueueID == uuid.Nil || discovered.Generation == uuid.Nil {
		return nil
	}
	hint, now, err := pendingADEReleaseWake(ctx, tx, enrolment, discovered.QueueID, time.Time{})
	if err != nil || hint != discovered {
		return err
	}
	var hasDispatch bool
	var acceptedAt pgtype.Timestamptz
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=$1),
		(SELECT accepted_at FROM mdm_push_rewakes WHERE enrolment_id=$1)`, enrolment).Scan(&hasDispatch, &acceptedAt)
	if err != nil || hasDispatch {
		return err
	}
	leads, covered, err := releaseLeadsQueue(ctx, tx, enrolment, hint.QueueID, now, acceptedAt)
	if err != nil || !leads || covered {
		return err
	}
	var created bool
	if _, err := tx.Exec(ctx, `SELECT mdm_schedule_push($1)`, enrolment); err != nil {
		return err
	}
	// The scheduler checks expiry at its own clock and may do nothing if
	// the last queued work just expired. Do not spend for a no-op.
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=$1)`, enrolment).Scan(&created); err != nil || !created {
		return err
	}
	return spendADEReleaseWake(ctx, tx, hint)
}

// SpendADEReleaseWakeOnClaim records a send already authorised by dispatch.
// The enrolment is locked. A slow claim may spend only for the exact head its
// receipt covered, at the same decision time. An ordinary claim passes a nil
// queue ID and zero time to check the current release head.
func SpendADEReleaseWakeOnClaim(ctx context.Context, tx pgx.Tx, enrolment, readyQueueID uuid.UUID, at time.Time) error {
	hint, now, err := pendingADEReleaseWake(ctx, tx, enrolment, readyQueueID, at)
	if err != nil || hint.QueueID == uuid.Nil {
		return err
	}
	leads, _, err := releaseLeadsQueue(ctx, tx, enrolment, hint.QueueID, now, pgtype.Timestamptz{})
	if err != nil || !leads {
		return err
	}
	return spendADEReleaseWake(ctx, tx, hint)
}
