package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// maximumDeviceRefusals is an internal retry bound, not a protocol bound. For a
// withdrawal observation it also counts answers that did not show the profile
// under declarative management: asking again without limit changes nothing. At
// the bound a profile that is no longer wanted leaves the manifest without that
// proof, because the device could still apply it.
const maximumDeviceRefusals = 10

// Failed/inconclusive observations use new challenges. The logical action and
// generation stay fixed, with append-only ownership rows for each command.
func (store *PostgresStore) retryObservationActionsTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var owned ownedProfileResult
	var declaration *uuid.UUID
	var present bool
	// Authenticate clears the queue. A withdrawal that lost its command that way
	// has no ownership row left and is sent again. A requester closure
	// stops only the old command. An explicit cancellation still stands.
	err := tx.QueryRow(ctx, `SELECT action.id,action.generation,action.action,action.profile_id,action.declaration_id,assignment.desired_present
FROM mdm_profile_route_actions action JOIN mdm_profile_assignments assignment ON assignment.id=action.assignment_id AND assignment.generation=action.generation
LEFT JOIN LATERAL (
 SELECT queue.state,queue.queue_position,queue.closed_reason FROM mdm_profile_command_ownership ownership
 JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.action_id=action.id
 ORDER BY queue.queue_position DESC LIMIT 1
) latest ON true
WHERE assignment.id=$1 AND (latest.state<>'cancelled' OR latest.closed_reason='requester-ended' OR latest.queue_position=action.manual_retry_from_position
 OR (latest.state IS NULL AND action.action IN('withdrawal_observation','withdrawal_sync','withdrawal_probe')))
AND (action.state IN('pending','refused') OR (latest.queue_position=action.manual_retry_from_position AND (action.state='parked' OR (action.state='acknowledged' AND action.action='declarative_apply'))))
AND (action.retry_after IS NULL OR action.retry_after<=clock_timestamp())
AND NOT EXISTS(SELECT 1 FROM mdm_profile_command_ownership ownership JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id WHERE ownership.action_id=action.id AND queue.state IN('queued','in_flight'))
ORDER BY action.created_at LIMIT 1 FOR UPDATE OF action`, assignment).Scan(&owned.actionID, &owned.generation, &owned.action, &owned.profileID, &declaration, &present)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var refusals int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM mdm_profile_command_ownership ownership
JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id JOIN mdm_profile_route_actions action ON action.id=ownership.action_id
WHERE ownership.action_id=$1 AND (queue.state='failed' OR (queue.state='acknowledged' AND action.action='withdrawal_observation')) AND queue.queue_position>COALESCE(action.manual_retry_from_position,0)`, owned.actionID).Scan(&refusals); err != nil {
		return err
	}
	owned.assignmentID = assignment
	if declaration != nil {
		owned.declarationID = *declaration
	}
	if refusals >= maximumDeviceRefusals {
		if owned.action == "withdrawal_observation" && !present && owned.declarationID != uuid.Nil {
			obs.Logger(ctx).WarnContext(ctx, "unwanted profile withdrawn without proof of its delivery")
			return store.withdrawDeclarationTx(ctx, tx, scope, enrolment, owned)
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='parked',retry_after=NULL,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID); err != nil {
			return err
		}
		obs.Logger(ctx).WarnContext(ctx, "profile action parked after repeated device refusals", "action", owned.action)
		return nil
	}
	requireSource := owned.action == "withdrawal_observation" || owned.action == "withdrawal_probe" || owned.action == "declarative_observation" || (owned.action == "predecessor_observation" && owned.declarationID != uuid.Nil)
	requestType := "ProfileList"
	switch owned.action {
	case "install":
		requestType = "InstallProfile"
	case "remove":
		requestType = "RemoveProfile"
	case "declarative_apply", "withdrawal_sync":
		requestType = "DeclarativeManagement"
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, requestType, requireSource); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	commandUUID := uuid.NewString()
	payload, err := profileListCommand(commandUUID)
	switch owned.action {
	case "install":
		var raw []byte
		if err := tx.QueryRow(ctx, `SELECT raw_profile FROM mdm_profiles WHERE id=$1`, owned.profileID).Scan(&raw); err != nil {
			return err
		}
		payload, err = installProfileCommand(commandUUID, raw)
	case "remove":
		var identifier string
		if err := tx.QueryRow(ctx, `SELECT profile_identifier FROM mdm_profile_assignments WHERE id=$1`, assignment).Scan(&identifier); err != nil {
			return err
		}
		payload, err = removeProfileCommand(commandUUID, identifier)
	case "declarative_apply", "withdrawal_sync":
		var token string
		query := `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`
		key := enrolment
		if owned.action == "withdrawal_sync" {
			query = `SELECT withdrawal_declarations_token FROM mdm_profile_route_actions WHERE id=$1`
			key = owned.actionID
		}
		if err := tx.QueryRow(ctx, query, key).Scan(&token); err != nil {
			return err
		}
		payload, err = declarative.DeclarativeManagementCommand(commandUUID, token, nowUTC())
	}
	if err != nil {
		return err
	}
	queueID, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolment, assignment, owned.generation, owned.actionID, owned.profileID, owned.declarationID, commandUUID, requestType, payload, nowUTC())
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='pending',retry_count=retry_count+1,retry_after=clock_timestamp()+LEAST(3600,5*power(2,LEAST(retry_count,10))) * interval '1 second',pre_observation_queue_id=CASE WHEN action='withdrawal_observation' THEN $2 ELSE pre_observation_queue_id END,probe_queue_id=CASE WHEN action='withdrawal_probe' THEN $2 ELSE probe_queue_id END,sync_queue_id=CASE WHEN action='withdrawal_sync' THEN $2 ELSE sync_queue_id END,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID, queueID)
	return err
}
