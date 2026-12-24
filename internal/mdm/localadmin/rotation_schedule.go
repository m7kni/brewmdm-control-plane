package localadmin

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdm "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

const (
	rotationPageSize   = 128
	rotationRetryDelay = 24 * time.Hour // Pace retries without blocking an authorised manual retry.
)

// rotationDeadline uses the earliest deadline of still-possible login
// passwords. An unanswered command may have taken effect, so its disclosure
// counts even if the previous password is still marked current. Only an
// acknowledgement starts an age clock; it also supersedes the old versions.
func rotationDeadline(held []version, timing runtimesettings.LocalAdminRotationTiming) (due time.Time, reason string) {
	for _, v := range held {
		state := v.effective()
		if !v.fresh() || (state != StateCurrent && state != StateUncertain) {
			continue
		}
		if state == StateCurrent && v.resolvedAt != nil {
			age := v.resolvedAt.Add(min(timing.MaximumAge, time.Duration(v.rotationDays)*24*time.Hour))
			if due.IsZero() || age.Before(due) {
				due, reason = age, audit.LocalAdminMaximumAge
			}
		}
		if v.firstRevealedAt != nil {
			reveal := v.firstRevealedAt.Add(timing.RevealDelay)
			if due.IsZero() || !reveal.After(due) {
				due, reason = reveal, audit.LocalAdminAfterReveal
			}
		}
	}
	return due, reason
}

func latestAutomaticAttempt(ctx context.Context, tx pgx.Tx, facts deviceFacts, enrolment uuid.UUID) (version, error) {
	var id uuid.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_ade_local_admin_custody
WHERE device_channel_id=$1 AND enrolment_id=$2 AND authentication_generation=$3 AND automatic_rotation_reason IS NOT NULL
ORDER BY requested_at DESC, id DESC LIMIT 1`, facts.Channel, enrolment, facts.Generation).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return version{}, nil
	}
	if err != nil {
		return version{}, err
	}
	attempts, err := readVersions(ctx, tx, enrolmentScope(facts, enrolment), 1, selectOne, id, false)
	if err != nil {
		return version{}, err
	}
	if len(attempts) != 1 {
		return version{}, ErrUnavailable
	}
	return attempts[0], nil
}

func unconfirmedAttempt(attempt version, held []version) bool {
	if state := attempt.effective(); !attempt.fresh() || (state != StateFailed && state != StateUncertain) {
		return false
	}
	for _, v := range held {
		if v.fresh() && v.effective() == StateCurrent && v.resolvedAt != nil && !v.resolvedAt.Before(attempt.requestedAt) {
			return false // A later acknowledgement settled the device's login password.
		}
	}
	return true
}

// This read is a superset of due targets, including ended automatic commands
// that need settling even if a settings edit moved their deadline. Nothing
// here authorises a rotation: the producer rechecks under the target lock.
const rotationCandidates = `SELECT DISTINCT c.device_channel_id, c.enrolment_id
FROM mdm_ade_local_admin_custody c
JOIN mdm_devices d ON d.device_channel_id=c.device_channel_id AND d.authentication_generation=c.authentication_generation
JOIN mdm_enrolments e ON e.id=c.enrolment_id
WHERE d.platform='macos' AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out
  AND c.device_channel_id>$1
  AND (
    (c.state='current' AND c.resolved_at + LEAST(c.rotation_interval_days::bigint * 86400,$2::bigint) * interval '1 second' <= $4::timestamptz)
    OR (c.state IN ('pending','current','uncertain') AND c.first_revealed_at + $3::bigint * interval '1 second' <= $4::timestamptz)
    OR (c.state='pending' AND c.automatic_rotation_reason IS NOT NULL)
  )
  AND NOT EXISTS (
    SELECT 1 FROM mdm_ade_local_admin_custody open
    JOIN mdm_enrolment_queue q ON q.command_id=open.command_id AND q.enrolment_id=open.enrolment_id
    WHERE open.device_channel_id=c.device_channel_id AND open.enrolment_id=c.enrolment_id
      AND open.authentication_generation=c.authentication_generation AND open.state='pending'
      AND (q.state IN ('queued','in_flight') OR
        (q.closed_reason='requester-ended' AND q.attempts>0 AND EXISTS (
          SELECT FROM mdm_commands m WHERE m.id=q.command_id AND m.expires_at>clock_timestamp())))
  )
ORDER BY c.device_channel_id, c.enrolment_id LIMIT $5`

type rotationCandidate struct {
	channel   string
	enrolment uuid.UUID
}

// SweepRotations settles expired attempts and queues due rotations for active
// managed Macs. asOf is the scheduler's clock; custody and audit timestamps
// still come from the database alongside the existing manual producer.
func (s *Service) SweepRotations(ctx context.Context, asOf time.Time) (int, error) {
	if s == nil || s.pool == nil || s.appender == nil || s.custody == nil || asOf.IsZero() {
		return 0, ErrUnavailable
	}
	settings := runtimesettings.NewStore(s.pool, runtimesettings.Shipped)
	timing, err := runtimesettings.ReadLocalAdminRotationTiming(ctx, settings, nil)
	if err != nil {
		return 0, err
	}
	var count int
	var firstFailure error
	var cursor string
	for ctx.Err() == nil {
		rows, err := s.pool.Query(ctx, rotationCandidates, cursor, int64(timing.MaximumAge/time.Second), int64(timing.RevealDelay/time.Second), asOf, rotationPageSize)
		if err != nil {
			return count, errors.Join(firstFailure, err)
		}
		page, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (rotationCandidate, error) {
			var c rotationCandidate
			err := row.Scan(&c.channel, &c.enrolment)
			return c, err
		})
		if err != nil {
			return count, errors.Join(firstFailure, err)
		}
		for _, c := range page {
			if ctx.Err() != nil {
				break
			}
			cursor = c.channel
			queued, err := s.sweepRotation(ctx, settings, c.enrolment, asOf)
			if err != nil && firstFailure == nil {
				firstFailure = err
			}
			if queued {
				count++
			}
		}
		if len(page) < rotationPageSize {
			break
		}
	}
	if ctx.Err() != nil {
		return count, errors.Join(firstFailure, ctx.Err())
	}
	return count, mdm.TargetFailures(firstFailure)
}

func (s *Service) sweepRotation(ctx context.Context, settings *runtimesettings.Store, enrolment uuid.UUID, asOf time.Time) (bool, error) {
	// The sealer can need a separate connection. Do not hold a target lock
	// and an application connection while preparing the replacement.
	secret, err := s.prepareRotationSecret(ctx)
	if err != nil {
		return false, err
	}
	var queued bool
	err = store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
			return err
		}
		facts, err := activeRotationFacts(ctx, tx, enrolment)
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrIneligible) || errors.Is(err, ErrNotFound) {
			return nil // The candidate changed while we acquired the target lock.
		}
		if err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if err = s.settle(ctx, tx, facts, now); err != nil {
			return err
		}
		held, err := readVersions(ctx, tx, enrolmentScope(facts, enrolment), noLimit, selectHeld, uuid.Nil, false)
		if err != nil {
			return err
		}
		timing, err := runtimesettings.ReadLocalAdminRotationTiming(ctx, settings, tx)
		if err != nil {
			return err
		}
		due, reason := rotationDeadline(held, timing)
		if due.IsZero() || asOf.Before(due) {
			return nil
		}
		attempt, err := latestAutomaticAttempt(ctx, tx, facts, enrolment)
		if err != nil {
			return err
		}
		if unconfirmedAttempt(attempt, held) && attempt.resolvedAt != nil && asOf.Before(attempt.resolvedAt.Add(rotationRetryDelay)) {
			return nil
		}
		_, err = s.queueRotation(ctx, tx, facts, enrolment, secret, pgtype.UUID{}, reason, now)
		if errors.Is(err, ErrConflict) || errors.Is(err, ErrIneligible) {
			return nil // Settle any old command without queuing on an ineligible target.
		}
		queued = err == nil
		return err
	})
	return queued && err == nil, err
}
