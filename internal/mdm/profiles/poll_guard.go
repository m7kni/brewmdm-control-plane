package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// GuardQueuedCommands runs after result reconciliation and before bytes are
// selected for this native response. It is independent of eager retirement.
func (store *PostgresStore) GuardQueuedCommands(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, idle bool) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT queue.id,queue.state,command.request_type,action.action,assignment.id,assignment.owner,
assignment.generation=ownership.generation AND action.generation=ownership.generation
AND action.assignment_id=assignment.id AND command.command_uuid=ownership.command_uuid
AND action.state='pending' AND assignment.authority_receipt_id IS NOT NULL
AND (action.action<>'withdrawal_sync' OR action.sync_queue_id=queue.id)
AND (action.action<>'withdrawal_observation' OR action.pre_observation_queue_id=queue.id)
AND (action.action<>'withdrawal_probe' OR action.probe_queue_id=queue.id)
AND (assignment.blocking_predecessor_queue_id IS NULL OR action.action='predecessor_observation')
AND CASE action.action
WHEN 'install' THEN assignment.desired_present AND assignment.desired_route='imperative' AND assignment.desired_profile_id=ownership.profile_id
WHEN 'declarative_apply' THEN assignment.desired_present AND assignment.desired_route='declarative' AND assignment.desired_profile_id=ownership.profile_id AND assignment.profile_declaration_id=ownership.declaration_id
WHEN 'remove' THEN NOT assignment.desired_present
WHEN 'install_observation' THEN assignment.desired_present AND assignment.desired_route='imperative'
WHEN 'remove_observation' THEN NOT assignment.desired_present
WHEN 'declarative_observation' THEN assignment.desired_present AND assignment.desired_route='declarative'
WHEN 'predecessor_observation' THEN true
ELSE NOT assignment.desired_present OR assignment.desired_route='imperative' END,
assignment.generation<>ownership.generation
FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id=queue.command_id
JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id
JOIN mdm_profile_assignments assignment ON assignment.id=ownership.assignment_id
JOIN mdm_profile_route_actions action ON action.id=ownership.action_id
WHERE queue.enrolment_id=$1 AND queue.state IN('queued','in_flight')
ORDER BY queue.queue_position FOR UPDATE OF assignment,action,queue`, enrolment)
	if err != nil {
		return err
	}
	type candidate struct {
		id                            uuid.UUID
		assignment                    uuid.UUID
		state, command, action, owner string
		valid, superseded             bool
	}
	var candidates []candidate
	for rows.Next() {
		var item candidate
		if err := rows.Scan(&item.id, &item.state, &item.command, &item.action, &item.assignment, &item.owner, &item.valid, &item.superseded); err != nil {
			rows.Close()
			return err
		}
		candidates = append(candidates, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	held := map[uuid.UUID]bool{}
	for _, item := range candidates {
		// A barrier set earlier in this pass stops the assignment's later rows too.
		if held[item.assignment] && item.action != "predecessor_observation" {
			item.valid = false
		}
		// Native poll is the last release boundary. A membership or source
		// retraction can precede the composer without changing the queued
		// generation; only present delivery needs this source fence. Removal
		// and predecessor observations must continue after revocation.
		if item.valid && item.owner == "layer" && (item.action == "install" || item.action == "declarative_apply" || item.action == "install_observation" || item.action == "declarative_observation") {
			item.valid, err = store.LayerDelayedAuthorityTx(ctx, tx, scope, enrolment, item.assignment)
			if err != nil {
				return err
			}
		}
		// Consent for a rollout can end while its profile waits in the queue.
		// Reads of what the Mac already holds may still go.
		if item.valid && item.owner == "patcher" && item.action == "install" {
			item.valid, err = store.patcherDelayedAuthorityTx(ctx, tx, scope, enrolment, item.assignment)
			if err != nil {
				return err
			}
			if item.valid {
				item.valid, err = store.patcherMaySendTx(ctx, tx, enrolment, item.assignment)
				if err != nil {
					return err
				}
			}
		}
		if item.valid && (item.action == "install" || item.action == "declarative_apply" || item.action == "withdrawal_observation" || item.action == "withdrawal_sync" || item.action == "withdrawal_probe") {
			var err error
			item.valid, err = store.currentRoutePermitsActionTx(ctx, tx, scope, enrolment, item.assignment, item.action)
			if err != nil {
				return err
			}
		}
		if item.valid {
			requireSource := item.action == "withdrawal_observation" || item.action == "withdrawal_probe" || item.action == "declarative_observation"
			err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, item.command, requireSource)
			if err != nil && !errors.Is(err, ErrForbidden) {
				return err
			}
			item.valid = err == nil
		}
		if item.valid {
			continue
		}
		// An Idle poll does not prove the device never received this command: a
		// lost response can also end in Idle. Holding the row would refuse every
		// poll until it expires, Lock and Erase included, so it leaves in_flight,
		// and the predecessor observation reads what the device really holds
		// before anything replaces it. A request carrying another command's
		// result keeps the refusal.
		if item.state == "in_flight" && !idle {
			return mdmcommand.ErrInvalidCommand
		}
		invalidated := item.state == "in_flight" && !item.superseded
		reason := "profile_generation_superseded"
		if invalidated {
			reason = "profile_command_invalidated"
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='parked',parked_at=clock_timestamp(),park_reason=$2,updated_at=clock_timestamp() WHERE id=$1 AND state IN ('queued','in_flight')`, item.id, reason); err != nil {
			return err
		}
		if item.state != "in_flight" {
			continue
		}
		if invalidated && (item.command == "InstallProfile" || item.command == "RemoveProfile") {
			kept, err := store.holdInvalidatedPredecessorTx(ctx, tx, scope, enrolment, item.assignment, item.id)
			if err != nil {
				return err
			}
			held[item.assignment] = kept
			continue
		}
		if err := store.observePredecessorTx(ctx, tx, scope, enrolment, item.assignment); err != nil {
			return err
		}
	}
	return nil
}

// holdInvalidatedPredecessorTx keeps the device-effect barrier for a parked
// command that may have run, and queues the read that can clear it. It reports
// whether the barrier stands. When no read can be queued (the inspection right
// is missing, or this generation has used its observation) it drops a barrier it
// set, because nothing could ever clear it and the assignment would be stranded.
func (store *PostgresStore) holdInvalidatedPredecessorTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment, queue uuid.UUID) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET blocking_predecessor_queue_id=$2,updated_at=clock_timestamp() WHERE id=$1 AND blocking_predecessor_queue_id IS NULL`, assignment, queue)
	if err != nil {
		return false, err
	}
	if err := store.observePredecessorTx(ctx, tx, scope, enrolment, assignment); err != nil {
		return false, err
	}
	if tag.RowsAffected() == 0 {
		return true, nil
	}
	var observing bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation WHERE action.assignment_id=$1 AND action.action='predecessor_observation' AND action.state='pending')`, assignment).Scan(&observing); err != nil {
		return false, err
	}
	if observing {
		return true, nil
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_assignments SET blocking_predecessor_queue_id=NULL,updated_at=clock_timestamp() WHERE id=$1 AND blocking_predecessor_queue_id=$2`, assignment, queue)
	return false, err
}

const selectAssignmentProfileRawSQL = `SELECT profile.raw_profile FROM mdm_profile_assignments assignment JOIN mdm_profiles profile ON profile.id=assignment.desired_profile_id WHERE assignment.id=$1 AND assignment.enrolment_id=$2`

// Route inputs can change between the periodic worker and a native poll. Do
// not serve obsolete work during that interval; the worker owns regeneration.
func (store *PostgresStore) currentRoutePermitsActionTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID, action string) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, err
	}
	input, found, err := store.lockRouteInputsTx(ctx, tx, scope, enrolment)
	if err != nil || !found {
		return false, err
	}
	var present bool
	if err := tx.QueryRow(ctx, `SELECT desired_present FROM mdm_profile_assignments WHERE id=$1 AND enrolment_id=$2 FOR UPDATE`, assignment, enrolment).Scan(&present); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	withdrawal := action == "withdrawal_observation" || action == "withdrawal_sync" || action == "withdrawal_probe"
	if !present {
		return withdrawal, nil
	}
	var raw []byte
	if err := tx.QueryRow(ctx, selectAssignmentProfileRawSQL, assignment, enrolment).Scan(&raw); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return false, err
	}
	if err := loadPresentation(ctx, tx, assignment, &input); err != nil {
		return false, err
	}
	input.Templated = configvariable.HasXMLMarker(raw)
	decision, err := SelectRoute(input)
	if err != nil || !decision.Persistable {
		return false, nil
	}
	return ((action == "install" || withdrawal) && decision.Route == RouteImperative) || (action == "declarative_apply" && decision.Route == RouteDeclarative), nil
}

// LayerRouteInputsTx captures the same locked device/route inputs as direct
// profile intent, allowing the composer to make a fresh route decision.
func (store *PostgresStore) LayerRouteInputsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID) (RouteInputs, bool, error) {
	return store.lockRouteInputsTx(ctx, tx, scope, enrolment)
}

func (store *PostgresStore) lockRouteInputsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID) (RouteInputs, bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return RouteInputs{}, false, err
	}
	return store.PreviewLayerRouteInputsTx(ctx, tx, enrolment)
}

// PreviewLayerRouteInputsTx reads the same route inputs in the caller's snapshot
// without taking a mutation scope or writing profile intent.
func (store *PostgresStore) PreviewLayerRouteInputsTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (RouteInputs, bool, error) {
	return ReadLayerRouteInputsTx(ctx, tx, enrolment, store.routing)
}

// PreviewLayerRouteInputsManyTx is PreviewLayerRouteInputsTx for many enrolments
// in two statements. An enrolment that isn't active is absent from the result.
func (store *PostgresStore) PreviewLayerRouteInputsManyTx(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]RouteInputs, error) {
	return ReadLayerRouteInputsManyTx(ctx, tx, enrolments, store.routing)
}

// ReadLayerRouteInputsManyTx reads route inputs in the caller's snapshot.
// Inactive enrolments are omitted; a missing target for an active enrolment is an error.
func ReadLayerRouteInputsManyTx(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID, routing RoutingConfig) (map[uuid.UUID]RouteInputs, error) {
	result := make(map[uuid.UUID]RouteInputs, len(enrolments))
	if len(enrolments) == 0 {
		return result, nil
	}
	rows, err := tx.Query(ctx, `SELECT enrolment.id,EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=enrolment.id),`+statusfacts.CurrentCapabilitiesExpression("enrolment")+`
FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=ANY($1::uuid[]) AND enrolment.enabled AND NOT enrolment.checked_out`, enrolments)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := make([]uuid.UUID, 0, len(enrolments))
	for rows.Next() {
		var id uuid.UUID
		var capabilities []byte
		input := RouteInputs{DeclarativeRouteEnabled: routing.DeclarativeEnabled, ProfileHostReady: routing.ProfileHostReady}
		if err = rows.Scan(&id, &input.DDMEnabled, &capabilities); err != nil {
			return nil, err
		}
		input.Capabilities = declarative.ParseClientCapabilities(capabilities)
		result[id] = input
		active = append(active, id)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	targets, err := validationtarget.ReadMany(ctx, tx, active)
	if err != nil {
		return nil, err
	}
	for _, id := range active {
		target, found := targets[id]
		if !found {
			return nil, pgx.ErrNoRows
		}
		input := result[id]
		input.Target = target
		result[id] = input
	}
	return result, nil
}

// ReadLayerRouteInputsTx shares route inputs with a read-only profile audience preview.
func ReadLayerRouteInputsTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, routing RoutingConfig) (RouteInputs, bool, error) {
	input := RouteInputs{DeclarativeRouteEnabled: routing.DeclarativeEnabled, ProfileHostReady: routing.ProfileHostReady}
	var capabilities []byte
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state WHERE enrolment_id=enrolment.id),`+statusfacts.CurrentCapabilitiesExpression("enrolment")+`
FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out`, enrolment).Scan(&input.DDMEnabled, &capabilities)
	if errors.Is(err, pgx.ErrNoRows) {
		return input, false, nil
	}
	if err != nil {
		return input, false, err
	}
	input.Target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return input, false, err
	}
	input.Capabilities = declarative.ParseClientCapabilities(capabilities)
	return input, true, nil
}
