package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// A terminal predecessor, including a withdrawn deferred command, permits
// observation only. The response to that observation decides its device effect.
func (store *PostgresStore) observePredecessorTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var owned ownedProfileResult
	var declaration *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT assignment.id,assignment.generation,ownership.profile_id,ownership.declaration_id
FROM mdm_profile_assignments assignment JOIN mdm_enrolment_queue queue ON queue.id=assignment.blocking_predecessor_queue_id
JOIN mdm_profile_command_ownership ownership ON ownership.queue_id=queue.id
WHERE assignment.id=$1 AND queue.state IN('acknowledged','failed','parked','cancelled')
AND NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id AND action.generation=assignment.generation AND action.action='predecessor_observation')
FOR UPDATE OF assignment`, assignment).Scan(&owned.assignmentID, &owned.generation, &owned.profileID, &declaration)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if declaration != nil {
		owned.declarationID = *declaration
	}
	return store.enqueueEffectObservation(ctx, tx, scope, enrolment, owned, "predecessor_observation")
}

func (store *PostgresStore) releasePredecessorTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, owned ownedProfileResult, ownership ProfileListOwnership, raw []byte) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if ownership == ProfileListDDMSource && owned.declarationID == uuid.Nil {
		return nil
	}
	if valid, err := store.validateDelayedAssignmentTx(ctx, tx, scope, enrolment, owned.assignmentID); err != nil || !valid {
		return err
	}
	var profile any
	var route any
	if ownership != ProfileListAbsent {
		profile = owned.profileID
		route = "imperative"
		if ownership == ProfileListDDMSource {
			route = "declarative"
		}
	} else if owned.declarationID != uuid.Nil {
		// The absent UUID belongs to the attempted declaration, not necessarily
		// the installed layer. Keep the observation about that UUID as absent.
		// Only the same fresh list can confirm the earlier command effect.
		var previous uuid.UUID
		var payloadUUID string
		err := tx.QueryRow(ctx, `SELECT p.id,p.profile_uuid::text FROM mdm_profile_assignments a
JOIN mdm_profiles p ON p.id=a.effective_profile_id AND p.profile_identifier=a.profile_identifier
WHERE a.id=$1 AND a.generation=$2 AND a.desired_present AND a.desired_route='imperative'
AND `+commandOwnedLayer, owned.assignmentID, owned.generation).Scan(&previous, &payloadUUID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil {
			prior, err := ParseProfileListOwnership(raw, owned.identifier, payloadUUID)
			if err != nil {
				return nil
			}
			if prior == ProfileListNoSource {
				profile, route = previous, "imperative"
			}
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',profile_list_ownership=$2,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID, string(ownership)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=$3,effective_route=$4,blocking_predecessor_queue_id=NULL,updated_at=clock_timestamp() WHERE id=$1 AND generation=$2`, owned.assignmentID, owned.generation, profile, route); err != nil {
		return err
	}
	return store.scheduleAssignmentTx(ctx, tx, scope, enrolment, owned.assignmentID)
}
