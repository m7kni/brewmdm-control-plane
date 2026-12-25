package command

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// DynamicAppRemovalEvaluator requires a live false verdict for every
// applicable rule in the authenticated Connect transaction.
type DynamicAppRemovalEvaluator func(context.Context, pgx.Tx, uuid.UUID, []uuid.UUID, *customattribute.PublicationRead) (bool, error)

// WithDynamicAppRemovalEvaluator attaches the live group evaluator. Without
// it a stored dynamic exit cannot authorise an offer.
func (queue *PostgresQueue) WithDynamicAppRemovalEvaluator(evaluate DynamicAppRemovalEvaluator) *PostgresQueue {
	queue.dynamicAppRemovalEvaluator = evaluate
	return queue
}

// DynamicAppExit pins one continuous exit, not a group name or a missing
// roster row. The database issues the token and revokes it on lost evidence.
type DynamicAppExit struct {
	Group uuid.UUID
	Exit  uuid.UUID
}

// Recheck opt-in and the acknowledged command install at every boundary.
// The coverage query separately requires fresh negative verdicts from every
// dynamic group that could cover the app, including this one. A retry
// cannot borrow this exit to undo a later withdrawal from another assignment.
func (source DynamicAppExit) requireCurrent(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) error {
	var current bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM device_group_enrolment_verdicts v
 JOIN mdm_enrolments e ON e.id=v.enrolment_id JOIN mdm_devices d USING(device_channel_id)
 JOIN mdm_apps_books_group_assignments a ON a.group_id=v.group_id AND a.removed_at IS NULL AND a.remove_on_unassign
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id AND lower(b.bundle_identifier)=lower($4)
 JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(a.unit_id,a.adam_id,a.pricing_param,v.enrolment_id)
 JOIN mdm_enrolment_queue q ON q.id=i.queue_id AND q.enrolment_id=e.id
 JOIN mdm_commands c ON c.id=q.command_id
 JOIN device_group_revisions departure ON departure.group_id=v.group_id AND departure.revision=(
 SELECT max(least(m.removed_revision,v.group_revision)) FROM device_group_enrolment_membership_spans m WHERE m.group_id=v.group_id AND m.enrolment_id=e.id AND m.added_revision<v.group_revision)
 WHERE v.group_id=$1 AND v.exit_id=$2 AND e.id=$3 AND v.authentication_generation=d.authentication_generation
 AND v.valid_until>clock_timestamp() AND a.assigned_at<=departure.created_at AND i.queued_at<=departure.created_at
 AND (i.retired_at IS NULL OR i.retired_at>=departure.created_at) AND i.declaration_id IS NULL AND i.queued_authentication_generation=d.authentication_generation
 AND c.request_type='InstallApplication' AND q.state='acknowledged' AND q.updated_at<=departure.created_at
 AND NOT EXISTS (
   SELECT 1 FROM mdm_apps_books_enrolment_assignments other
   LEFT JOIN mdm_apps_books_asset_bundles ob ON ob.adam_id=other.adam_id
   WHERE other.enrolment_id=e.id AND other.removed_at>=departure.created_at
   AND (ob.adam_id IS NULL OR lower(ob.bundle_identifier)=lower(b.bundle_identifier))
   UNION ALL
   SELECT 1 FROM mdm_apps_books_group_assignments other
   LEFT JOIN mdm_apps_books_asset_bundles ob ON ob.adam_id=other.adam_id
   JOIN device_group_enrolment_memberships m ON m.group_id=other.group_id AND m.enrolment_id=e.id
   JOIN device_group_revisions member ON member.group_id=m.group_id AND member.revision=m.revision
   LEFT JOIN device_group_revisions successor ON successor.group_id=m.group_id AND successor.revision=m.revision+1
   WHERE other.group_id<>a.group_id AND (ob.adam_id IS NULL OR lower(ob.bundle_identifier)=lower(b.bundle_identifier))
   AND greatest(departure.created_at,other.assigned_at,member.created_at)<least(coalesce(other.removed_at,'infinity'),coalesce(successor.created_at,'infinity'))
 ) FOR SHARE OF v,a)`, source.Group, source.Exit, enrolment, bundle).Scan(&current)
	if err != nil {
		return err
	}
	if !current {
		return &ManagedAppRemovalBlocker{Kind: "unknown-membership", ID: enrolment}
	}
	return nil
}

// Connect already holds the channel lifecycle prefix (including manifest,
// physical device and enrolment rows). That serialises direct assignments,
// declarations, ownership and correlation. Take the existing shared roster
// delivery lease next, just as the install producer does. It excludes roster
// additions, group assignments and scope admissions, including absent rows.
// Discover the original use without locking the user ahead of its token.
// The admission helpers take the token, user and custom role locks in order.
//
// A check the schedule queued names no person, so an explicit system actor is
// returned only for that scheduled event. Any other missing requester fails
// closed. Its authority is the assignment's removal choice, which
// requireCurrent reads again at this same boundary.
func lockDynamicDelivery(ctx context.Context, tx pgx.Tx, enrolment, checkID uuid.UUID) (auth.Actor, error) {
	if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
		return auth.Actor{}, err
	}
	var eventType string
	var user, use, token *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT ev.event_type,ev.actor_user_id,link.use_event_id,admitted.actor_token_id FROM mdm_managed_app_removal_checks a
 JOIN audit_events ev ON ev.subject_id=$2 AND ev.data->>'commandUuid'=a.request_id::text
   AND (ev.event_type='mdm.remote-operation.requested' AND ev.data->>'command'='RemoveApplication' OR ev.event_type='mdm.apps-books.removal-queued')
 LEFT JOIN api_agent_domain_events link ON link.event_id=ev.id
 LEFT JOIN api_token_audit_events admitted ON admitted.id=link.use_event_id
 WHERE a.queue_id=$1`, checkID, enrolment).Scan(&eventType, &user, &use, &token)
	var actor auth.Actor
	if err == nil {
		if user == nil {
			if eventType != "mdm.apps-books.removal-queued" {
				err = auth.ErrSessionUnavailable
			} else {
				actor = auth.SystemJobActor(auth.SystemPurposeDynamicAppRemoval)
			}
		} else {
			actor, err = requireDynamicRemovalActor(ctx, tx, *user, use, token)
		}
	}
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, auth.ErrSessionUnavailable) {
		return auth.Actor{}, &ManagedAppRemovalBlocker{Kind: "removal-authority", ID: enrolment}
	}
	if err != nil {
		return auth.Actor{}, err
	}
	rows, err := tx.Query(ctx, `SELECT holder.serial_number FROM (SELECT $1::uuid AS enrolment_id) app CROSS JOIN LATERAL (`+appLicenceHoldersSQL+`) holder ORDER BY 1`, enrolment)
	if err != nil {
		return auth.Actor{}, err
	}
	holders, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return auth.Actor{}, err
	}
	for _, holder := range holders {
		if err := mdm.LockAppLicenceDelivery(ctx, tx, holder); err != nil {
			return auth.Actor{}, err
		}
	}
	return actor, nil
}

func requireDynamicRemovalActor(ctx context.Context, tx pgx.Tx, user uuid.UUID, use, token *uuid.UUID) (auth.Actor, error) {
	var tokenUse uuid.NullUUID
	if use != nil {
		if token == nil {
			return auth.Actor{}, auth.ErrSessionUnavailable
		}
		session := auth.Session{UserID: user.String(), AgentGrant: &auth.AgentGrant{TokenID: *token, UseID: *use, Capability: authz.DeviceGroupsManage}}
		if err := auth.RequireAgentGrant(ctx, tx, session, authz.DeviceGroupsManage, true, authz.DeviceDestructive); err != nil {
			return auth.Actor{}, err
		}
		tokenUse = uuid.NullUUID{UUID: *use, Valid: true}
	}
	// The interactive check was already admitted. Delivery needs current
	// capabilities, not a still-open browser session or a new step-up.
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, user, auth.LockShare)
	if err != nil {
		return auth.Actor{}, err
	}
	actor := auth.Actor{Principal: principal, TokenUse: tokenUse}
	decision, err := auth.Decide(ctx, tx, actor, auth.CapabilityOperation("mdm.dynamic-app-removal", authz.DeviceGroupsManage, authz.DeviceDestructive))
	if err != nil {
		return auth.Actor{}, err
	}
	if decision.Result != auth.Permit {
		return auth.Actor{}, auth.ErrSessionUnavailable
	}
	return actor, nil
}

// Every potentially covering dynamic assignment must still have a fresh
// negative. NULL means a missing verdict, an expired verdict or no source.
func requireDynamicRemovalCoverage(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, source DynamicAppExit) ([]uuid.UUID, *time.Time, error) {
	if err := source.requireCurrent(ctx, tx, enrolment, bundle); err != nil {
		return nil, nil, err
	}
	var groups []uuid.UUID
	var until *time.Time
	err := tx.QueryRow(ctx, `SELECT array_agg(DISTINCT g.id ORDER BY g.id),
 CASE WHEN count(*)=count(v.group_id) THEN min(v.valid_until) END
 FROM mdm_apps_books_group_assignments a JOIN device_group_rules r ON r.group_id=a.group_id
 JOIN device_groups g ON g.id=r.group_id
 LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 JOIN mdm_enrolments e ON e.id=$1 JOIN mdm_devices d USING(device_channel_id)
 LEFT JOIN device_group_enrolment_verdicts v ON v.group_id=g.id AND v.group_revision=g.current_revision
 AND v.enrolment_id=e.id AND v.authentication_generation=d.authentication_generation
 AND v.verdict='false' AND v.evaluated_at>=r.updated_at AND v.rule_digest=sha256(convert_to(r.rule::text,'UTF8'))
 AND v.evaluated_at<=clock_timestamp() AND v.valid_until>clock_timestamp()
 WHERE a.removed_at IS NULL AND (b.adam_id IS NULL OR lower(b.bundle_identifier)=lower($2))`, enrolment, bundle).Scan(&groups, &until)
	if err == nil && until == nil {
		err = &ManagedAppRemovalBlocker{Kind: "unknown-membership", ID: enrolment}
	}
	return groups, until, err
}

// A revoked source must not fall back to static behaviour. Read the stored
// discriminator independently of the current-evidence view, including when
// the rule or assignment was deleted while waiting for the device.
func (queue *PostgresQueue) checkStoredRemovalCoverage(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, automatic, dynamic bool, checkID uuid.UUID, publication *customattribute.PublicationRead) error {
	if !dynamic {
		return checkAppRemovalCoverage(ctx, tx, enrolment, bundle, automatic, nil)
	}
	blocked := &ManagedAppRemovalBlocker{Kind: "unknown-membership", ID: enrolment}
	if !automatic || queue.dynamicAppRemovalEvaluator == nil {
		return blocked
	}
	actor, err := lockDynamicDelivery(ctx, tx, enrolment, checkID)
	if err != nil {
		return err
	}
	var source DynamicAppExit
	err = tx.QueryRow(ctx, `SELECT group_id,exit_id
 FROM mdm_current_dynamic_removal_checks WHERE queue_id=$1`, checkID).Scan(&source.Group, &source.Exit)
	if errors.Is(err, pgx.ErrNoRows) {
		return blocked
	}
	if err != nil {
		return err
	}
	op := auth.CapabilityOperation("mdm.dynamic-app-removal", authz.DeviceGroupsManage, authz.DeviceDestructive)
	if actor.SystemJob {
		op = auth.Operation{Key: auth.OpKeyDynamicAppRemoval}
	}
	decision, err := auth.Decide(ctx, tx, actor, op)
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return blocked
	}
	if err := checkAppRemovalIntent(ctx, tx, enrolment, bundle, nil); err != nil {
		return err
	}
	if err := checkAutomaticRemovalConflicts(ctx, tx, enrolment, bundle, true); err != nil {
		return err
	}
	// Evaluating only the departing group would let another retained
	// assignment whose facts just changed lose its protection until refresh.
	groups, until, err := requireDynamicRemovalCoverage(ctx, tx, enrolment, bundle, source)
	if err != nil {
		return err
	}
	current, err := queue.dynamicAppRemovalEvaluator(ctx, tx, enrolment, groups, publication)
	if err != nil {
		return err
	}
	if !current {
		return blocked
	}
	if err := tx.QueryRow(ctx, `SELECT $2::timestamptz>clock_timestamp() AND EXISTS(SELECT 1 FROM mdm_current_dynamic_removal_checks WHERE queue_id=$1)`, checkID, *until).Scan(&current); err != nil {
		return err
	}
	if !current {
		return blocked
	}
	return nil
}
