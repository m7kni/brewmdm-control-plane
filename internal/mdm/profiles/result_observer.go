package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

type ownedProfileResult struct {
	assignmentID, actionID, profileID, declarationID uuid.UUID
	generation                                       int64
	action, identifier, payloadUUID, requestType     string
	commandUUID                                      string
	current                                          bool
}

// ObserveCommandResult advances only the exact action-owned in-flight command
// generation. A late acknowledgement remains history but cannot mutate the
// current assignment generation.
//
// One ProfileList answers every profile observation that was waiting when it
// was sent, so the number of ProfileList commands does not grow with the number
// of profiles.
func (store *PostgresStore) ObserveCommandResult(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, result mdmcommand.Result) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if store == nil || tx == nil || enrolmentID == uuid.Nil || result.Status != "Acknowledged" || result.CommandUUID == "" {
		return nil
	}
	answered, err := answerQueuedProfileListsTx(ctx, tx, enrolmentID, result)
	if err != nil {
		return err
	}
	for _, commandUUID := range append([]string{result.CommandUUID}, answered...) {
		result.CommandUUID = commandUUID
		if err := store.observeOwnedResult(ctx, tx, scope, enrolmentID, result); err != nil {
			return err
		}
	}
	return nil
}

// answerQueuedProfileListsTx records an acknowledged profile observation as the
// answer to the enrolment's other profile observations that were queued before
// it was sent and never sent themselves. Every one carries the same request. It
// returns their command UUIDs in queue order.
func answerQueuedProfileListsTx(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, result mdmcommand.Result) ([]string, error) {
	rows, err := tx.Query(ctx, `SELECT waiting.id,waiting.command_id,command.command_uuid,answer.sent_at,clock_timestamp()
FROM mdm_enrolment_queue answer
JOIN mdm_commands answer_command ON answer_command.id=answer.command_id AND answer_command.command_uuid=$2 AND answer_command.request_type='ProfileList'
JOIN mdm_profile_command_ownership answer_owner ON answer_owner.queue_id=answer.id
JOIN mdm_enrolment_queue waiting ON waiting.enrolment_id=answer.enrolment_id AND waiting.state='queued' AND waiting.sent_at IS NULL AND waiting.attempts=0 AND waiting.created_at<=answer.sent_at
JOIN mdm_commands command ON command.id=waiting.command_id AND command.request_type='ProfileList' AND command.expires_at>clock_timestamp()
JOIN mdm_profile_command_ownership owner ON owner.queue_id=waiting.id
JOIN mdm_profile_route_actions action ON action.id=owner.action_id AND action.created_at<=answer.sent_at
WHERE answer.enrolment_id=$1 AND answer.state='acknowledged' AND answer.sent_at IS NOT NULL
ORDER BY waiting.queue_position FOR UPDATE OF waiting`, enrolmentID, result.CommandUUID)
	if err != nil {
		return nil, err
	}
	type waitingList struct {
		Queue, Command uuid.UUID
		UUID           string
		SentAt, Now    time.Time
	}
	waiting, err := pgx.CollectRows(rows, pgx.RowToStructByPos[waitingList])
	if err != nil {
		return nil, err
	}
	queries := mdmdb.New(tx)
	var answered []string
	for _, list := range waiting {
		queue, received := pgconv.UUID(list.Queue), pgtype.Timestamptz{Time: list.Now, Valid: true}
		if _, err := tx.Exec(ctx, `UPDATE mdm_enrolment_queue SET sent_at=$2 WHERE id=$1`, list.Queue, list.SentAt); err != nil {
			return nil, err
		}
		if _, err := queries.InsertMDMCommandResultHistory(ctx, mdmdb.InsertMDMCommandResultHistoryParams{ID: pgconv.UUID(uuid.New()), QueueID: queue, Status: result.Status, RawPayload: result.Raw, ReceivedAt: received}); err != nil {
			return nil, err
		}
		if err := queries.UpsertMDMCommandResult(ctx, mdmdb.UpsertMDMCommandResultParams{QueueID: queue, EnrolmentID: pgconv.UUID(enrolmentID), CommandID: pgconv.UUID(list.Command), Status: result.Status, RawPayload: result.Raw, ReceivedAt: received}); err != nil {
			return nil, err
		}
		if _, err := queries.MarkMDMCommandTerminal(ctx, mdmdb.MarkMDMCommandTerminalParams{QueueID: queue, State: string(mdmcommand.StateAcknowledged), UpdatedAt: received}); err != nil {
			return nil, err
		}
		answered = append(answered, list.UUID)
	}
	return answered, nil
}

func (store *PostgresStore) observeOwnedResult(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, result mdmcommand.Result) error {
	owned, found, err := loadOwnedProfileResult(ctx, tx, enrolmentID, result.CommandUUID)
	if err != nil || !found {
		return err
	}
	if !owned.current {
		_, err = tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',updated_at=clock_timestamp() WHERE id=$1 AND state='pending'`, owned.actionID)
		if err != nil {
			return err
		}
		return store.observePredecessorTx(ctx, tx, scope, enrolmentID, owned.assignmentID)
	}
	switch owned.action {
	case "install", "remove":
		if _, err = tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',updated_at=clock_timestamp() WHERE id=$1`, owned.actionID); err != nil {
			return err
		}
		return store.enqueueEffectObservation(ctx, tx, scope, enrolmentID, owned, owned.action+"_observation")
	case "declarative_apply":
		_, err = tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',updated_at=clock_timestamp() WHERE id=$1`, owned.actionID)
		return err
	case "install_observation", "remove_observation", "declarative_observation":
		if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolmentID, "ProfileList", owned.action == "declarative_observation"); err != nil {
			if errors.Is(err, ErrForbidden) {
				return nil
			}
			return err
		}
		ownership, parseErr := ParseProfileListOwnership(result.Raw, owned.identifier, owned.payloadUUID)
		if parseErr != nil {
			return nil
		}
		return store.advanceEffectObservation(ctx, tx, scope, owned, ownership)
	case "predecessor_observation":
		if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolmentID, "ProfileList", owned.declarationID != uuid.Nil); err != nil {
			if errors.Is(err, ErrForbidden) {
				return nil
			}
			return err
		}
		ownership, err := ParseProfileListOwnership(result.Raw, owned.identifier, owned.payloadUUID)
		if err != nil {
			return nil
		}
		return store.releasePredecessorTx(ctx, tx, scope, enrolmentID, owned, ownership, result.Raw)
	case "withdrawal_observation", "withdrawal_probe":
		if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolmentID, "ProfileList", true); err != nil {
			if errors.Is(err, ErrForbidden) {
				return nil
			}
			return err
		}
		ownership, parseErr := ParseProfileListOwnership(result.Raw, owned.identifier, owned.payloadUUID)
		if parseErr != nil {
			return nil
		}
		if owned.action == "withdrawal_observation" {
			return store.advanceWithdrawalObservation(ctx, tx, scope, enrolmentID, owned, ownership)
		}
		return store.advanceWithdrawalProbe(ctx, tx, scope, enrolmentID, owned, ownership)
	case "withdrawal_sync":
		return store.advanceWithdrawalSync(ctx, tx, scope, enrolmentID, owned)
	default:
		return nil
	}
}

func loadOwnedProfileResult(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID, commandUUID string) (ownedProfileResult, bool, error) {
	var value ownedProfileResult
	var declarationID *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT assignment.id,action.id,action.profile_id,action.declaration_id,ownership.generation,action.action,
assignment.profile_identifier,profile.profile_uuid::text,command.request_type,(assignment.generation=ownership.generation)
FROM mdm_profile_command_ownership ownership
JOIN mdm_enrolment_queue queue ON queue.id=ownership.queue_id
JOIN mdm_commands command ON command.id=queue.command_id
JOIN mdm_profile_assignments assignment ON assignment.id=ownership.assignment_id
JOIN mdm_profile_route_actions action ON action.id=ownership.action_id
JOIN mdm_profiles profile ON profile.id=action.profile_id
WHERE queue.enrolment_id=$1 AND command.command_uuid=$2 AND ownership.command_uuid=command.command_uuid
  AND action.state='pending' FOR UPDATE OF assignment,action`, enrolmentID, commandUUID).Scan(&value.assignmentID, &value.actionID, &value.profileID, &declarationID, &value.generation, &value.action, &value.identifier, &value.payloadUUID, &value.requestType, &value.current)
	if errors.Is(err, pgx.ErrNoRows) {
		return value, false, nil
	}
	if err != nil {
		return value, false, err
	}
	if declarationID != nil {
		value.declarationID = *declarationID
	}
	value.commandUUID = commandUUID
	return value, true, nil
}

func (store *PostgresStore) advanceWithdrawalObservation(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, owned ownedProfileResult, ownership ProfileListOwnership) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if permitted, err := store.currentRoutePermitsActionTx(ctx, tx, scope, enrolmentID, owned.assignmentID, "withdrawal_observation"); err != nil || !permitted {
		return err
	}
	// A profile that is not wanted and not listed may be an offer nobody took, or
	// one the device could not install and still reports as invalid. Withdraw the
	// declaration on that fresh absence without claiming ownership of a profile.
	var absentUnwanted bool
	if ownership == ProfileListAbsent {
		if err := tx.QueryRow(ctx, `SELECT NOT desired_present FROM mdm_profile_assignments WHERE id=$1 AND generation=$2`, owned.assignmentID, owned.generation).Scan(&absentUnwanted); err != nil {
			return err
		}
	}
	if (!absentUnwanted && ownership != ProfileListDDMSource) || owned.declarationID == uuid.Nil {
		_, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='refused',profile_list_ownership=$2,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID, string(ownership))
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET profile_list_ownership=$2,pre_observation_result_id=(SELECT history.id FROM mdm_command_result_history history
JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=history.queue_id
WHERE ownership.action_id=$1 AND ownership.command_uuid=$3 AND history.status='Acknowledged') WHERE id=$1`, owned.actionID, string(ownership), owned.commandUUID); err != nil {
		return err
	}
	return store.withdrawDeclarationTx(ctx, tx, scope, enrolmentID, owned)
}

// withdrawDeclarationTx takes the profile's declaration out of the manifest and
// queues the synchronisation that a fresh probe follows. The caller has settled
// that the withdrawal may proceed.
func (store *PostgresStore) withdrawDeclarationTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, owned ownedProfileResult) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolmentID, "DeclarativeManagement", false); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	if err := declarative.NewPostgresEngine(store.pool, false).WithStatusSubscriptionsEnabled(store.routing.DDMStatusSubscriptionsEnabled).UnassignProfileRouteLegacyTx(ctx, tx, scope, owned.declarationID, enrolmentID); err != nil {
		return err
	}
	if err := recordProfileRouteAuditTx(ctx, tx, "mdm.profile.declarative-removal", uuid.Nil, owned.assignmentID, owned.generation, RouteDeclarative); err != nil {
		return err
	}
	var token string
	var generation int64
	var manifest []byte
	if err := tx.QueryRow(ctx, `SELECT declarations_token,manifest_generation,manifest FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolmentID).Scan(&token, &generation, &manifest); err != nil {
		return err
	}
	digest := sha256.Sum256(manifest)
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',updated_at=clock_timestamp() WHERE id=$1`, owned.actionID); err != nil {
		return err
	}
	actionID, commandUUID := uuid.New(), uuid.NewString()
	payload, err := declarative.DeclarativeManagementCommand(commandUUID, token, nowUTC())
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,withdrawal_manifest_generation,withdrawal_declarations_token,withdrawal_manifest_digest,state)
VALUES($1,$2,$3,'withdrawal_sync',$4,$5,$6,$7,$8,'pending')`, actionID, owned.assignmentID, owned.generation, owned.profileID, owned.declarationID, generation, token, digest[:]); err != nil {
		return err
	}
	queueID, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolmentID, owned.assignmentID, owned.generation, actionID, owned.profileID, owned.declarationID, commandUUID, "DeclarativeManagement", payload, nowUTC())
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH linked AS (UPDATE mdm_profile_route_actions SET sync_queue_id=$2 WHERE id=$1)
UPDATE mdm_profile_assignments SET transition_state='declarative_withdrawal_pending',updated_at=clock_timestamp() WHERE id=$3 AND generation=$4`, actionID, queueID, owned.assignmentID, owned.generation)
	return err
}

func (store *PostgresStore) advanceWithdrawalSync(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, owned ownedProfileResult) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if permitted, err := store.currentRoutePermitsActionTx(ctx, tx, scope, enrolmentID, owned.assignmentID, "withdrawal_sync"); err != nil || !permitted {
		return err
	}
	var witness uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT witness.id FROM mdm_profile_route_actions action JOIN mdm_profile_manifest_witnesses witness ON witness.id=action.manifest_witness_id AND witness.action_id=action.id AND witness.generation=action.generation JOIN mdm_enrolment_queue sync ON sync.id=action.sync_queue_id WHERE action.id=$1 AND sync.state='acknowledged'`, owned.actionID).Scan(&witness); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolmentID, "ProfileList", true); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',updated_at=clock_timestamp() WHERE id=$1`, owned.actionID); err != nil {
		return err
	}
	actionID, commandUUID := uuid.New(), uuid.NewString()
	payload, err := profileListCommand(commandUUID)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,manifest_witness_id,state) VALUES($1,$2,$3,'withdrawal_probe',$4,$5,$6,'pending')`, actionID, owned.assignmentID, owned.generation, owned.profileID, owned.declarationID, witness); err != nil {
		return err
	}
	queueID, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("profile observation"), enrolmentID, owned.assignmentID, owned.generation, actionID, owned.profileID, owned.declarationID, commandUUID, "ProfileList", payload, nowUTC())
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `WITH linked AS (UPDATE mdm_profile_route_actions SET probe_queue_id=$2 WHERE id=$1)
UPDATE mdm_profile_assignments SET transition_state='removal_verification_pending',updated_at=clock_timestamp() WHERE id=$3 AND generation=$4`, actionID, queueID, owned.assignmentID, owned.generation)
	return err
}

func (store *PostgresStore) advanceWithdrawalProbe(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolmentID uuid.UUID, owned ownedProfileResult, ownership ProfileListOwnership) error {
	if err := scope.Require(tx, []uuid.UUID{enrolmentID}); err != nil {
		return err
	}
	if permitted, err := store.currentRoutePermitsActionTx(ctx, tx, scope, enrolmentID, owned.assignmentID, "withdrawal_probe"); err != nil || !permitted {
		return err
	}
	// A withdrawal that began without proof of the delivery is proved only if the
	// fresh probe observes absence and the profile is not wanted. It cannot
	// authorise an imperative follow-up for a present profile. Authenticate may
	// have cleared the earlier commands and answers; the actions keep the outcome.
	var admissible bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_route_actions probe
JOIN mdm_profile_manifest_witnesses witness ON witness.id=probe.manifest_witness_id AND witness.assignment_id=probe.assignment_id AND witness.generation=probe.generation
JOIN mdm_profile_route_actions sync ON sync.id=witness.action_id AND sync.state='acknowledged' AND sync.withdrawal_manifest_generation=witness.manifest_generation AND sync.withdrawal_declarations_token=witness.declarations_token AND sync.withdrawal_manifest_digest=witness.manifest_digest
 AND (sync.sync_queue_id IS NULL OR EXISTS(SELECT 1 FROM mdm_enrolment_queue sync_queue WHERE sync_queue.id=sync.sync_queue_id AND sync_queue.state='acknowledged'))
JOIN mdm_profile_route_actions pre ON pre.assignment_id=probe.assignment_id AND pre.generation=probe.generation AND pre.action='withdrawal_observation' AND pre.state='acknowledged'
JOIN mdm_enrolment_queue probe_queue ON probe_queue.id=probe.probe_queue_id AND probe_queue.created_at>witness.served_at
JOIN mdm_enrolments enrolment ON enrolment.id=witness.enrolment_id AND enrolment.device_channel_id=witness.device_channel_id AND enrolment.user_channel_id IS NULL
WHERE probe.id=$1 AND witness.enrolment_id=$2
  AND (pre.profile_list_ownership='declarative_managed' OR ($3 AND EXISTS (
      SELECT 1 FROM mdm_profile_assignments assignment
      WHERE assignment.id=probe.assignment_id AND assignment.generation=probe.generation AND assignment.enrolment_id=enrolment.id
        AND NOT assignment.desired_present))))`, owned.actionID, enrolmentID, ownership == ProfileListAbsent).Scan(&admissible); err != nil {
		return err
	}
	if !admissible {
		return nil
	}
	resultID := uuid.Nil
	if err := tx.QueryRow(ctx, `SELECT history.id FROM mdm_command_result_history history JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=history.queue_id WHERE ownership.action_id=$1 AND ownership.command_uuid=$2 AND history.status='Acknowledged'`, owned.actionID, owned.commandUUID).Scan(&resultID); err != nil {
		return err
	}
	if ownership == ProfileListDDMSource {
		_, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='refused',profile_list_ownership=$2,probe_result_id=$3,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID, string(ownership), resultID)
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',profile_list_ownership=$2,probe_result_id=$3,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID, string(ownership), resultID); err != nil {
		return err
	}
	var desiredProfile uuid.UUID
	var desiredPresent bool
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT assignment.desired_present,profile.id,profile.raw_profile FROM mdm_profile_assignments assignment JOIN mdm_profiles profile ON profile.id=COALESCE(assignment.desired_profile_id,$3) WHERE assignment.id=$1 AND assignment.generation=$2`, owned.assignmentID, owned.generation, owned.profileID).Scan(&desiredPresent, &desiredProfile, &raw); err != nil {
		return err
	}
	if !desiredPresent && ownership == ProfileListAbsent {
		// Only terminal device-observed absence releases a refused layer claim.
		_, err := tx.Exec(ctx, `WITH withdrawn AS (
 UPDATE mdm_profile_assignments SET effective_profile_id=NULL,effective_route=NULL,profile_declaration_id=NULL,transition_state='absent',updated_at=clock_timestamp()
 WHERE id=$1 AND generation=$2 RETURNING enrolment_id,presentation
)
INSERT INTO mdm_layer_triggers(kind,enrolment_id)
SELECT 'route', withdrawn.enrolment_id FROM withdrawn
JOIN mdm_layer_device_state head ON head.enrolment_id=withdrawn.enrolment_id
JOIN mdm_layer_evaluations evaluation ON evaluation.id=head.latest_evaluation_id AND evaluation.enrolment_id=withdrawn.enrolment_id
WHERE withdrawn.presentation='interactive' AND head.status='rejected-compile-invalid'
 AND evaluation.rejection_claimants @> jsonb_build_array(jsonb_build_object('reason',$3::text))`, owned.assignmentID, owned.generation, InteractiveProfileOverlapCause)
		return err
	}
	if !desiredPresent {
		var hadImperative bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_profile_route_actions observation JOIN mdm_profiles profile ON profile.id=observation.profile_id WHERE observation.assignment_id=$1 AND observation.action='install_observation' AND observation.state='acknowledged' AND observation.profile_list_ownership='present_without_source' AND profile.profile_identifier=$2 AND profile.profile_uuid=$3)`, owned.assignmentID, owned.identifier, owned.payloadUUID).Scan(&hadImperative); err != nil {
			return err
		}
		if !hadImperative {
			return nil
		}
	}
	actionID, commandUUID := uuid.New(), uuid.NewString()
	action, requestType, state := "install", "InstallProfile", "imperative_install_pending"
	payload, err := installProfileCommand(commandUUID, raw)
	if !desiredPresent {
		action, requestType, state = "remove", "RemoveProfile", "imperative_remove_pending"
		payload, err = removeProfileCommand(commandUUID, owned.identifier)
	}
	if err != nil {
		return err
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolmentID, requestType, false); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,state) VALUES($1,$2,$3,$5,$4,'pending')`, actionID, owned.assignmentID, owned.generation, desiredProfile, action); err != nil {
		return err
	}
	if _, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolmentID, owned.assignmentID, owned.generation, actionID, desiredProfile, uuid.Nil, commandUUID, requestType, payload, nowUTC()); err != nil {
		return err
	}
	if !desiredPresent {
		if err := store.recordQueuedRemovalTx(ctx, tx, enrolmentID, owned.assignmentID, owned.identifier, commandUUID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_assignments SET transition_state=$3,profile_declaration_id=NULL,updated_at=clock_timestamp() WHERE id=$1 AND generation=$2`, owned.assignmentID, owned.generation, state)
	return err
}

func nowUTC() (now time.Time) { return time.Now().UTC() }
