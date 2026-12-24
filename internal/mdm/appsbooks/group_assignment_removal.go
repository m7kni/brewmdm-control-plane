package appsbooks

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// An explicit static membership and opted-in assignment must both exist before
// the edit. An acknowledged install ties the asset to this generation; the
// removal producer still asks the device whether that exact app is managed.
const staticAppCandidatesSQL = `WITH candidates AS (
 SELECT e.id AS enrolment_id,b.bundle_identifier,g.id AS group_id,a.unit_id,a.adam_id,a.pricing_param
 FROM device_groups g
 JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=COALESCE($1::bigint,g.current_revision)
 JOIN mdm_enrolments e ON e.id=m.enrolment_id
 JOIN mdm_devices d USING (device_channel_id)
 JOIN mdm_apps_books_group_assignments a ON a.group_id=g.id AND a.removed_at IS NULL AND a.remove_on_unassign
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(a.unit_id,a.adam_id,a.pricing_param,e.id)
 JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.enrolment_id=e.id
 JOIN mdm_commands c ON c.id=q.command_id
 WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND (e.enrolment_type='device' OR e.enrolment_type='user-enrollment-device' AND d.platform='ios')
  AND i.retired_at IS NULL AND i.declaration_id IS NULL AND i.queued_authentication_generation=d.authentication_generation
  AND c.request_type='InstallApplication' AND q.state='acknowledged'
  AND NOT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=g.id)
)`

const staticAppRemovalCandidatesSQL = staticAppCandidatesSQL + `
SELECT DISTINCT ON (enrolment_id,lower(bundle_identifier)) enrolment_id,bundle_identifier FROM candidates`

type appExitTarget struct {
	Enrolment uuid.UUID
	Bundle    string
	dynamic   *command.DynamicAppExit
	// The install, and the assignment that asked for removal with its author.
	// Only a scheduled removal records them: it has no person as its actor.
	install, assignment, author uuid.UUID
	adamID                      string
}

func readStaticAppExitTarget(row pgx.CollectableRow) (appExitTarget, error) {
	var target appExitTarget
	err := row.Scan(&target.Enrolment, &target.Bundle)
	return target, err
}

// LockDynamicGroupExitTargets takes the lifecycle prefix before the group
// writer lock. Include renewals so an authorised evaluation can pick up a
// scheduled exit without attributing the schedule to the rule editor.
func LockDynamicGroupExitTargets(ctx context.Context, tx pgx.Tx, group uuid.UUID) (*mdm.TargetMutationScope, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT v.enrolment_id FROM device_group_enrolment_verdicts v
 JOIN mdm_apps_books_group_assignments a ON a.group_id=v.group_id AND a.removed_at IS NULL AND a.remove_on_unassign
 JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(a.unit_id,a.adam_id,a.pricing_param,v.enrolment_id)
 JOIN mdm_enrolments e ON e.id=v.enrolment_id AND e.enabled AND NOT e.checked_out
 WHERE v.group_id=$1 AND ((v.verdict='true' AND i.retired_at IS NULL) OR v.exit_id IS NOT NULL) AND i.declaration_id IS NULL
 ORDER BY v.enrolment_id`, group)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	return mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: ids})
}

// dynamicGroupExitTargets reads only the database's continuous true-to-false
// token. The last positive roster dates the departure, so an assignment added
// after the exit cannot authorise a retrospective removal. An exit that already
// has a check is spent, whoever queued it and however it ended.
func dynamicGroupExitTargets(ctx context.Context, tx pgx.Tx, group uuid.UUID) ([]appExitTarget, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT ON (v.enrolment_id,lower(b.bundle_identifier)) v.enrolment_id,b.bundle_identifier,v.exit_id,i.id,a.adam_id,a.id,a.assigned_by_user_id
 FROM device_group_enrolment_verdicts v
 JOIN device_groups g ON g.id=v.group_id AND g.current_revision=v.group_revision
 JOIN LATERAL (SELECT max(least(m.removed_revision,v.group_revision)) AS revision FROM device_group_enrolment_membership_spans m WHERE m.group_id=v.group_id AND m.enrolment_id=v.enrolment_id AND m.added_revision<v.group_revision) gone ON true
 JOIN device_group_revisions departure ON departure.group_id=g.id AND departure.revision=gone.revision
 JOIN mdm_apps_books_group_assignments a ON a.group_id=g.id AND a.removed_at IS NULL AND a.remove_on_unassign AND a.assigned_at<=departure.created_at
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(a.unit_id,a.adam_id,a.pricing_param,v.enrolment_id)
 JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.enrolment_id=v.enrolment_id
 JOIN mdm_commands c ON c.id=q.command_id
 WHERE v.group_id=$1 AND v.exit_id IS NOT NULL AND v.valid_until>clock_timestamp()
 AND (i.retired_at IS NULL OR i.retired_at>=departure.created_at) AND i.declaration_id IS NULL
 AND i.queued_authentication_generation=v.authentication_generation AND i.queued_at<=departure.created_at AND q.updated_at<=departure.created_at
 AND c.request_type='InstallApplication' AND q.state='acknowledged'
 AND NOT EXISTS(SELECT 1 FROM mdm_managed_app_removal_checks prior JOIN mdm_enrolment_queue pq ON pq.id=prior.queue_id
 WHERE pq.enrolment_id=v.enrolment_id AND prior.authentication_generation=v.authentication_generation AND lower(prior.bundle_identifier)=lower(b.bundle_identifier)
 AND (prior.dynamic_exit_id=v.exit_id OR (prior.dynamic_exit_id IS NOT NULL AND pq.created_at>=departure.created_at)))
 ORDER BY v.enrolment_id,lower(b.bundle_identifier),b.bundle_identifier,a.assigned_at,a.id,i.id`, group)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (appExitTarget, error) {
		target := appExitTarget{dynamic: &command.DynamicAppExit{Group: group}}
		err := row.Scan(&target.Enrolment, &target.Bundle, &target.dynamic.Exit, &target.install, &target.adamID, &target.assignment, &target.author)
		return target, err
	})
}

// QueueDynamicGroupExitRemovals queues the exits an authorised evaluation
// found, under that actor's authority and name.
func QueueDynamicGroupExitRemovals(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, actor auth.Session, group uuid.UUID) error {
	targets, err := dynamicGroupExitTargets(ctx, tx, group)
	if err != nil {
		return err
	}
	return queueAutomaticAppRemovals(ctx, tx, scope, actor, authz.DeviceGroupsManage, targets)
}

// LockScheduledGroupExitTargets takes the lifecycle prefix for the exits a
// scheduled evaluation has published, before the group writer lock. It returns
// nil when there is nothing to queue. A departed device that another
// assignment still covers keeps its exit for as long as it stays out, so read
// that coverage first and leave such a device unlocked: the schedule runs
// every minute. The queueing preview repeats every check under the locks.
func LockScheduledGroupExitTargets(ctx context.Context, tx pgx.Tx, group uuid.UUID) (*mdm.TargetMutationScope, error) {
	targets, err := dynamicGroupExitTargets(ctx, tx, group)
	if err != nil {
		return nil, err
	}
	ready := targets[:0]
	for _, target := range targets {
		if err := command.PreviewManagedAppRemovalIntent(ctx, tx, target.Enrolment, target.Bundle); automaticRemovalBlocked(err) {
			continue
		} else if err != nil {
			return nil, err
		}
		ready = append(ready, target)
	}
	return lockAutomaticRemovalTargets(ctx, tx, ready)
}

// QueueScheduledGroupExitRemovals queues the exits a scheduled evaluation
// proved. Nobody asked for that evaluation, so no person's permission is
// consulted or recorded: the assignment's removal choice is the authority, at
// queueing here and again at each delivery. The caller holds the group writer
// lock, taken after LockScheduledGroupExitTargets.
func QueueScheduledGroupExitRemovals(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, group uuid.UUID) error {
	targets, err := dynamicGroupExitTargets(ctx, tx, group)
	if err != nil {
		return err
	}
	var at time.Time
	for _, target := range targets {
		if err := command.PreviewManagedAppAutomaticRemoval(ctx, tx, target.Enrolment, target.Bundle, target.dynamic); automaticRemovalBlocked(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := scope.Require(tx, []uuid.UUID{target.Enrolment}); err != nil {
			return err
		}
		if at.IsZero() {
			if at, err = store.DatabaseNow(ctx, tx); err != nil {
				return err
			}
		}
		if err := queueScheduledAppRemoval(ctx, tx, scope, target, at); err != nil && !automaticRemovalBlocked(err) {
			return err
		}
	}
	return nil
}

// The control plane is the actor. The record names the assignment whose removal
// choice is the authority, and the person who made it, as facts.
func queueScheduledAppRemoval(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, target appExitTarget, now time.Time) error {
	check, err := command.QueueManagedAppRemoval(ctx, tx, scope, uuid.Nil, uuid.Nil, target.Enrolment, target.Bundle, now, target.dynamic)
	if err != nil {
		return err
	}
	entry, err := audit.NewMDMAppsBooksRemovalQueued(audit.Server(), audit.MDMAppsBooksRemoval{
		Enrolment: target.Enrolment, Install: target.install, CommandUUID: check, AdamID: target.adamID, At: now,
		Group: target.dynamic.Group, Assignment: target.assignment, AssignedBy: target.author,
	})
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}

func staticGroupExitTargets(ctx context.Context, tx pgx.Tx, group uuid.UUID, retained []uuid.UUID, revision *int64) ([]appExitTarget, error) {
	rows, err := tx.Query(ctx, staticAppRemovalCandidatesSQL+`
 WHERE group_id=$2 AND enrolment_id<>ALL($3::uuid[])
 ORDER BY enrolment_id,lower(bundle_identifier),bundle_identifier`, revision, group, retained)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, readStaticAppExitTarget)
}

func (s *CatalogueService) groupWithdrawalTargets(ctx context.Context, tx pgx.Tx, unit uuid.UUID, asset Asset, retained []uuid.UUID) ([]appExitTarget, error) {
	rows, err := tx.Query(ctx, staticAppRemovalCandidatesSQL+`
 WHERE (unit_id,adam_id,pricing_param)=($2,$3,$4) AND group_id<>ALL($5::uuid[])
 ORDER BY enrolment_id,lower(bundle_identifier),bundle_identifier LIMIT $6`, nil, unit, asset.AdamID, asset.PricingParam, retained, s.assign.RemovalTargets+1)
	if err != nil {
		return nil, err
	}
	targets, err := pgx.CollectRows(rows, readStaticAppExitTarget)
	if err != nil {
		return nil, err
	}
	if len(targets) > s.assign.RemovalTargets {
		return nil, ErrRemovalTooLarge
	}
	return targets, nil
}

// LockStaticGroupExitTargets discovers only the lifecycle lock prefix. Call it
// before the group writer lock. The locked mutation reads its exact old roster
// again after setting the new revision within the same transaction.
func LockStaticGroupExitTargets(ctx context.Context, tx pgx.Tx, group uuid.UUID, retained []uuid.UUID) (*mdm.TargetMutationScope, error) {
	targets, err := staticGroupExitTargets(ctx, tx, group, retained, nil)
	if err != nil {
		return nil, err
	}
	return lockAutomaticRemovalTargets(ctx, tx, targets)
}

func lockAutomaticRemovalTargets(ctx context.Context, tx pgx.Tx, targets []appExitTarget) (*mdm.TargetMutationScope, error) {
	if len(targets) == 0 {
		return nil, nil
	}
	ids := make([]uuid.UUID, 0, len(targets))
	for _, target := range targets {
		if len(ids) == 0 || ids[len(ids)-1] != target.Enrolment {
			ids = append(ids, target.Enrolment)
		}
	}
	return mdm.LockTargetMutationSet(ctx, tx, ids)
}

// QueueStaticGroupExitRemovals handles an exact static MDM roster replacement.
// The caller holds the group writer lock, and has updated current_revision in
// this transaction. Other coverage (including a direct assignment or a native
// declaration) is checked against that new revision by the removal producer.
func QueueStaticGroupExitRemovals(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, actor auth.Session, group uuid.UUID, previous int64, retained []uuid.UUID) error {
	targets, err := staticGroupExitTargets(ctx, tx, group, retained, &previous)
	if err != nil {
		return err
	}
	return queueAutomaticAppRemovals(ctx, tx, scope, actor, authz.DeviceGroupsManage, targets)
}

// The group write is already visible to this transaction, so a retained or
// newly added assignment takes precedence over an automatic uninstall. A static
// roster can lose a whole fleet at once, so those are queued as one set. A
// dynamic exit is proved and queued one at a time.
func queueAutomaticAppRemovals(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, actor auth.Session, capability authz.Capability, targets []appExitTarget) error {
	if len(targets) == 0 {
		return nil
	}
	user, sid, err := auth.OperationIdentity(actor)
	if err != nil {
		return auth.ErrSessionUnavailable
	}
	var at time.Time
	// Only a removal that the device and other intent allow needs the authority.
	authorise := func() error {
		if !at.IsZero() {
			return nil
		}
		at, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if actor.AgentGrant != nil {
			err = auth.RequireAgentGrant(ctx, tx, actor, capability, true, authz.DeviceDestructive)
		} else {
			err = requireRemovalAuthority(ctx, tx, actor, user, sid, at)
		}
		if err != nil {
			return err
		}
		// Scope may have narrowed since HTTP admission. Only an unscoped
		// actor can turn a fleet-wide group edit into an uninstall.
		return requireRemovalTargetScope(ctx, tx, user, RemovalRequest{}, nil)
	}
	static := []command.ManagedAppExit{}
	for _, target := range targets {
		if target.dynamic == nil {
			static = append(static, command.ManagedAppExit{Enrolment: target.Enrolment, Bundle: target.Bundle})
			continue
		}
		if err := command.PreviewManagedAppAutomaticRemoval(ctx, tx, target.Enrolment, target.Bundle, target.dynamic); automaticRemovalBlocked(err) {
			continue
		} else if err != nil {
			return err
		}
		if err := scope.Require(tx, []uuid.UUID{target.Enrolment}); err != nil {
			return err
		}
		if err := authorise(); err != nil {
			return err
		}
		if err := queueAuditedAppRemoval(ctx, tx, scope, user, uuid.Nil, target.Enrolment, target.Bundle, at, target.dynamic); err != nil && !automaticRemovalBlocked(err) {
			return err
		}
	}
	removable, err := command.PreviewManagedAppGroupExits(ctx, tx, static, command.ManagedAppGroupChange{})
	if err != nil || !slices.Contains(removable, true) {
		return err
	}
	if err := authorise(); err != nil {
		return err
	}
	checks, err := command.QueueManagedAppExits(ctx, tx, scope, static, at)
	if err != nil {
		return err
	}
	_, err = auditQueuedAppRemovals(ctx, tx, user, static, checks, at)
	return err
}

func automaticRemovalBlocked(err error) bool {
	var blocker *command.ManagedAppRemovalBlocker
	return errors.Is(err, command.ErrManagedAppRemovalIneligible) || errors.As(err, &blocker)
}
