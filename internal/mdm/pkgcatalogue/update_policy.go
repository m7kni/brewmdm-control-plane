package pkgcatalogue

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/titles"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
)

// ErrUpdateOwner means a known provider, rather than native catalogue policy,
// owns updates for this title.
var ErrUpdateOwner = errors.New("the title's update owner does not honour native catalogue update policy")

// ErrVendorSelfUpdate refuses new native policy for a non-feed title with a
// documented vendor updater. It does not describe the customer's settings.
var ErrVendorSelfUpdate = fmt.Errorf("%w: the vendor documents a built-in updater", ErrUpdateOwner)

// VendorSelfUpdateReason is the closed assignment refusal reason for that case.
const VendorSelfUpdateReason = "vendor-self-update"

// DispatchDeadlineReached describes a sent update that was admitted after its deadline.
const DispatchDeadlineReached = "deadline-reached"

// DispatchAppClosed records an early send after a current not-running report.
const DispatchAppClosed = "app-not-running"

// requireNativeUpdateOwner retains the existing release-source check when
// evaluating standing assignments. Non-feed facts only govern new writes.
func requireNativeUpdateOwner(bundle string) error {
	return nativeUpdateOwnerConflict(bundle, false)
}

func nativeUpdateOwnerConflict(bundle string, includeNonFeed bool) error {
	definitions, err := titles.Shipped()
	if err != nil {
		return err
	}
	for _, title := range definitions {
		if title.TargetBundleIdentifier != bundle {
			continue
		}
		if title.ReleaseSource != nil && title.ReleaseSource.UpdateOwner != "native" {
			return ErrUpdateOwner
		}
		if includeNonFeed && title.NonFeed != nil && title.NonFeed.UpdateOwner == titles.UpdateOwnerVendor {
			return ErrVendorSelfUpdate
		}
		break
	}
	return nil
}

const elapsedDay = 24 * time.Hour

type updatePolicy struct {
	mode                    string
	delayDays, deadlineDays int
}

func (p updatePolicy) valid(limits Limits) bool {
	return (p.mode == ModeRequired || p.mode == ModeUpdateOnly) && p.delayDays >= 0 && p.delayDays <= limits.UpdateTimingDays &&
		p.deadlineDays >= 0 && p.deadlineDays <= limits.UpdateTimingDays
}

func (p updatePolicy) nondefault() bool {
	return p.mode == ModeUpdateOnly || p.delayDays != 0 || p.deadlineDays != 0
}

type resolvedUpdatePolicy struct {
	updatePolicy
	anchor  uuid.UUID
	readyAt *time.Time
}

// assignmentUpdatePolicy considers only assignments resolving the selected
// approved revision. Intent must agree; a shared pin and follower can have
// different release times, in which case both delays must have elapsed.
func assignmentUpdatePolicy(ctx context.Context, tx pgx.Tx, item, revision uuid.UUID, assignments []uuid.UUID) (resolvedUpdatePolicy, bool, error) {
	rows, err := tx.Query(ctx, `SELECT a.id,a.mode,a.release_delay_days,a.deadline_days,
 CASE WHEN a.release_delay_days=0 THEN NULL WHEN a.version_policy='fixed' THEN r.approved_at ELSE (
  SELECT max(p.promoted_at) FROM mdm_package_catalogue_promotions p WHERE p.item_id=a.item_id AND p.revision_id=r.id
 ) END
 FROM mdm_package_catalogue_assignments a
 JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 JOIN mdm_package_catalogue_revisions r ON r.item_id=i.id AND r.id=COALESCE(a.revision_id,i.active_revision_id)
 WHERE a.item_id=$1 AND r.id=$2 AND a.id=ANY($3::uuid[]) AND a.withdrawn_at IS NULL
 ORDER BY a.created_at,a.id`, item, revision, assignments)
	if err != nil {
		return resolvedUpdatePolicy{}, false, err
	}
	defer rows.Close()
	var out resolvedUpdatePolicy
	var missingClock bool
	for rows.Next() {
		var id uuid.UUID
		var policy updatePolicy
		var releaseAt *time.Time
		if err := rows.Scan(&id, &policy.mode, &policy.delayDays, &policy.deadlineDays, &releaseAt); err != nil {
			return resolvedUpdatePolicy{}, false, err
		}
		if out.anchor == uuid.Nil {
			out.anchor, out.updatePolicy = id, policy
		} else if out.updatePolicy != policy {
			return resolvedUpdatePolicy{}, true, nil
		}
		if policy.delayDays == 0 {
			continue
		}
		if releaseAt == nil {
			missingClock = true
			continue
		}
		ready := releaseAt.UTC().Add(time.Duration(policy.delayDays) * elapsedDay)
		if out.readyAt == nil || ready.After(*out.readyAt) {
			out.readyAt = &ready
		}
	}
	if missingClock {
		out.readyAt = nil
	}
	return out, false, rows.Err()
}

func (p resolvedUpdatePolicy) waitingForRelease(now time.Time) bool {
	return p.delayDays > 0 && (p.readyAt == nil || now.Before(*p.readyAt))
}

// applyUpdateTiming is used by both status and reconciliation. A missing
// process producer is not a closed app: scheduled updates wait until due.
// Neither the deadline nor this read claims that the title is installed.
func applyUpdateTiming(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, now time.Time, settled bool, out *evaluation) error {
	p := out.policy
	out.status.ReleaseReadyAt = p.readyAt
	if p.deadlineDays == 0 || out.generation == uuid.Nil {
		return nil
	}
	var due time.Time
	err := tx.QueryRow(ctx, `SELECT due_at FROM mdm_package_catalogue_update_deadlines
 WHERE item_id=$1 AND enrolment_id=$2 AND authentication_generation=$3 AND assignment_id=$4`,
		item, enrolment, out.generation, p.anchor).Scan(&due)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if settled {
		out.finishClock = err == nil
		return nil
	}
	if err == nil {
		due = due.UTC()
		out.status.DeadlineAt, out.status.Overdue = &due, !now.Before(due)
	}
	latest := out.status.LatestAttempt
	queued := out.decision.state == StateQueued && latest != nil && latest.Delivery.Queued.Command == "queued" && latest.deadline != nil
	if queued && latest.DispatchedAt == nil && p.waitingForRelease(now) {
		out.decision = decision{state: StateWaitingRelease}
		return nil
	}
	if queued && latest.DispatchedAt == nil && (out.desired == nil || latest.revision != out.desired.id) {
		// The first-send guard will discard these superseded bytes. A
		// process observation for the new selection cannot release them.
		return nil
	}
	if !queued && (out.decision.action == "" || !out.decision.updating) {
		return nil
	}
	if out.status.Overdue {
		out.deadlineAdmission = !queued
		return nil
	}
	out.startClock = !queued && errors.Is(err, pgx.ErrNoRows)
	fact, err := observation.PendingAppState(ctx, tx, item, enrolment, now)
	if err != nil {
		return err
	}
	switch fact {
	case string(appobservation.PendingAppRunningStateV1NotRunning):
		// Keep the update action. The Mac can reopen the app before polling.
	case string(appobservation.PendingAppRunningStateV1Running):
		out.decision = decision{state: StateWaitingAppClose}
	default:
		out.decision = decision{state: StateWaitingProcessEvidence}
	}
	return nil
}

// persistUpdateTiming runs only under the target and standing item/group
// locks, after the caller has checked native delivery and current inventory.
// A release is deliberately not part of the identity of a pending deadline.
func persistUpdateTiming(ctx context.Context, tx pgx.Tx, item, enrolment uuid.UUID, now time.Time, out *evaluation) error {
	if out.finishClock {
		_, err := tx.Exec(ctx, `DELETE FROM mdm_package_catalogue_update_deadlines
 WHERE item_id=$1 AND enrolment_id=$2 AND authentication_generation=$3 AND assignment_id=$4`,
			item, enrolment, out.generation, out.policy.anchor)
		return err
	}
	if !out.startClock {
		return nil
	}
	due := now.Add(time.Duration(out.policy.deadlineDays) * elapsedDay)
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_package_catalogue_update_deadlines(item_id,enrolment_id,authentication_generation,assignment_id,started_at,due_at)
 VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (item_id,enrolment_id) DO UPDATE SET
 authentication_generation=EXCLUDED.authentication_generation, assignment_id=EXCLUDED.assignment_id,
 started_at=EXCLUDED.started_at, due_at=EXCLUDED.due_at`, item, enrolment, out.generation, out.policy.anchor, now, due); err != nil {
		return err
	}
	out.status.DeadlineAt = &due
	return nil
}

func (e evaluation) attemptDeadline() *time.Time {
	if !e.decision.updating {
		return nil
	}
	return e.status.DeadlineAt
}
