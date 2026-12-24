package declarative

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// startedOverSQL is true when the current authentication generation began in
// Setup Assistant. A device reports AwaitingConfiguration only there, so what
// an earlier generation installed went with the erase. A managed migration
// also waits in Setup Assistant but keeps the device's data, so it is not
// evidence of an erase.
const startedOverSQL = `SELECT EXISTS(SELECT 1 FROM mdm_setup_assistant_states setup
JOIN mdm_enrolments enrolment ON enrolment.id=setup.enrolment_id
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.ade
 AND enrolment.user_channel_id IS NULL AND enrolment.enrolment_type='device'
 AND setup.hold_started_at IS NOT NULL AND setup.hold_authentication_generation=device.authentication_generation
 AND NOT EXISTS(SELECT 1 FROM mdm_ade_managed_migrations migration
  WHERE migration.enrolment_id=enrolment.id AND migration.authentication_generation=device.authentication_generation))`

// erasedAssignmentSQL selects the enrolment's assignments whose work all
// predates the current authentication generation: some action was started for
// the current assignment generation, but no install or declarative apply since
// the device authenticated. A withdrawal queued after the erase does not count,
// because it only looks for what the erase removed. The catalogue rollout reads
// the authentication time itself, so its assignments are left to it.
const erasedAssignmentSQL = `SELECT assignment.id FROM mdm_profile_assignments assignment
JOIN mdm_enrolments enrolment ON enrolment.id=assignment.enrolment_id
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
JOIN mdm_activation_lock_authentications authentication ON authentication.device_channel_id=device.device_channel_id
 AND authentication.authentication_generation=device.authentication_generation
WHERE assignment.enrolment_id=$1 AND assignment.owner<>'patcher' AND assignment.transition_state<>'absent'
 AND EXISTS(SELECT 1 FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id
  AND action.generation=assignment.generation AND action.action<>'predecessor_observation')
 AND NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions applied WHERE applied.assignment_id=assignment.id
  AND applied.action IN ('install','declarative_apply') AND applied.created_at>=authentication.authenticated_at)`

// RestoreAfterEraseTx recovers an active enrolment whose current authentication
// generation began in Setup Assistant. It forgets the effects of the erased
// installation, asks the composer to deliver the standing profiles again and
// restarts declarative management. It reports whether it changed anything, and
// changes nothing once the current generation has its own deliveries, so any
// caller may repeat it. The caller holds scope for the enrolment.
func RestoreAfterEraseTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolmentID uuid.UUID) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return false, err
	}
	var startedOver bool
	if err := tx.QueryRow(ctx, startedOverSQL, enrolmentID).Scan(&startedOver); err != nil || !startedOver {
		return false, err
	}
	forgotten, owed, err := ForgetErasedEffectsTx(ctx, tx, scope, enrolmentID)
	if err != nil {
		return false, err
	}
	if forgotten {
		if _, err := tx.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,enrolment_id) SELECT 'route',head.enrolment_id FROM mdm_layer_device_state head
WHERE head.enrolment_id=$1 AND NOT EXISTS(SELECT 1 FROM mdm_layer_triggers WHERE kind='route' AND enrolment_id=$1)`, enrolmentID); err != nil {
			return false, err
		}
	}
	if owed {
		if err := QueueOwedSyncTx(ctx, tx, enrolmentID); err != nil {
			return false, err
		}
	}
	return forgotten || owed, nil
}

// ForgetErasedEffectsTx records that an erase removed every profile delivered
// before the current authentication generation, whoever owns the assignment,
// and that the generation owes a declarative synchronisation. Standing intent,
// operator declarations and status subscriptions are unchanged. The caller has
// proved the erase, cleared the former generation's queue and holds scope.
func ForgetErasedEffectsTx(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolmentID uuid.UUID) (forgotten, owed bool, err error) {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return false, false, err
	}
	if tx == nil || enrolmentID == uuid.Nil {
		return false, false, errors.New("erased profile invalidation request is invalid")
	}
	rows, err := tx.Query(ctx, erasedAssignmentSQL+` ORDER BY assignment.id FOR UPDATE OF assignment`, enrolmentID)
	if err != nil {
		return false, false, err
	}
	assignments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return false, false, err
	}
	if len(assignments) > 0 {
		pairs, err := tx.Query(ctx, `SELECT DISTINCT d.id,d.identifier FROM mdm_profile_assignments a
JOIN mdm_declarations d ON d.id=a.profile_declaration_id
WHERE a.id=ANY($1::uuid[]) AND d.origin='profile_route'
 AND d.declaration_type IN ('com.apple.configuration.legacy','com.apple.configuration.legacy.interactive') ORDER BY d.id`, assignments)
		if err != nil {
			return false, false, err
		}
		if err := removeProfileRoutePairsTx(ctx, tx, pairs, enrolmentID); err != nil {
			return false, false, err
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=NULL,effective_route=NULL,profile_declaration_id=NULL,
transition_state='absent',retry_after=NULL,updated_at=clock_timestamp() WHERE id=ANY($1::uuid[])`, assignments); err != nil {
			return false, false, err
		}
	}
	// The Authenticate cleared the queue, so any DeclarativeManagement command
	// in it, or a debt for this generation, means the restart is under way.
	tag, err := tx.Exec(ctx, `INSERT INTO mdm_automatic_declarative_syncs(enrolment_id,authentication_generation,queue_id,declarations_token)
SELECT enrolment.id,device.authentication_generation,$2,manifest.declarations_token FROM mdm_enrolments enrolment
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
JOIN mdm_enrolment_declarative_state ddm ON ddm.enrolment_id=enrolment.id
JOIN mdm_enrolment_declaration_manifests manifest ON manifest.enrolment_id=enrolment.id
LEFT JOIN mdm_automatic_declarative_syncs sync ON sync.enrolment_id=enrolment.id
WHERE enrolment.id=$1 AND device.authentication_generation IS NOT NULL
 AND sync.authentication_generation IS DISTINCT FROM device.authentication_generation
 AND NOT EXISTS(SELECT 1 FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
  WHERE queue.enrolment_id=enrolment.id AND command.request_type='DeclarativeManagement')
ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,
queue_id=EXCLUDED.queue_id,declarations_token=EXCLUDED.declarations_token,observed=false`, enrolmentID, uuid.Nil)
	if err != nil {
		return false, false, err
	}
	return len(assignments) > 0, tag.RowsAffected() > 0, nil
}
