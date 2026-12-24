package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// A withdrawn unit stays in the authority table. On-device absence requires
// a CheckOut or an observation; a queue ACK is not enough.
func (store *PostgresStore) withdrawLayerUnitTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, authority LayerAuthority, unit string) (LayerUnitResult, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return LayerUnitResult{}, err
	}
	result := LayerUnitResult{CompileUnit: unit}
	var assignment uuid.UUID
	var identifier, route, priorState string
	var generation int64
	var present bool
	var profileID uuid.UUID
	var declaration *uuid.UUID
	var digest []byte
	err := tx.QueryRow(ctx, `SELECT assignment.id,assignment.profile_identifier,assignment.desired_route,assignment.generation,assignment.desired_present,unit.profile_id,assignment.profile_declaration_id,unit.contributors_digest,assignment.transition_state FROM mdm_layer_units unit JOIN mdm_profile_assignments assignment ON assignment.id=unit.profile_assignment_id WHERE unit.enrolment_id=$1 AND unit.compile_unit=$2 AND assignment.owner='layer' FOR UPDATE OF assignment,unit`, enrolment, unit).Scan(&assignment, &identifier, &route, &generation, &present, &profileID, &declaration, &digest, &priorState)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, nil
	}
	if err != nil {
		return result, err
	}
	if !present {
		result.AssignmentID = assignment
		result.ProfileGeneration = generation
		return result, nil
	}
	now, err := storeNow(ctx, tx)
	if err != nil {
		return result, err
	}
	generation++
	predecessor, err := retireProfileGenerationTx(ctx, tx, assignment, generation, now)
	if err != nil {
		return result, err
	}
	state, action, requestType := "imperative_remove_pending", "remove", "RemoveProfile"
	if declaration != nil {
		state, action, requestType = "declarative_withdrawal_observation_pending", "withdrawal_observation", "ProfileList"
	} else if priorState == "absent" && !predecessor.Valid {
		state = "absent"
	}
	receipt := uuid.New()
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL,generation=$2,transition_state=$3,authority_receipt_id=$4,blocking_predecessor_queue_id=$5,retry_after=NULL,layer_generation=$6,updated_at=$7 WHERE id=$1`, assignment, generation, state, receipt, predecessor, authority.Generation, now); err != nil {
		return result, err
	}
	setDigest, err := LayerContributorDigest(nil)
	if err != nil {
		return result, err
	}
	var rawDigest [sha256.Size]byte
	if err := tx.QueryRow(ctx, `SELECT raw_sha256 FROM mdm_profiles WHERE id=$1`, profileID).Scan(&digest); err != nil {
		return result, err
	}
	copy(rawDigest[:], digest)
	if err := insertLayerReceipt(ctx, tx, receipt, assignment, unit, generation, authority, setDigest, rawDigest, Route(route), now); err != nil {
		return result, err
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_layer_units SET last_changed_generation=$3,authority_generation=$3,contributors_digest=$4 WHERE enrolment_id=$1 AND compile_unit=$2`, enrolment, unit, authority.Generation, setDigest[:]); err != nil {
		return result, err
	}
	result.AssignmentID = assignment
	result.ProfileGeneration = generation
	result.Changed = true
	if state == "absent" || predecessor.Valid {
		return result, nil
	}
	commandUUID := uuid.NewString()
	payload, err := removeProfileCommand(commandUUID, identifier)
	if err != nil {
		return result, err
	}
	declarationID := uuid.Nil
	if declaration != nil {
		declarationID = *declaration
		profileID, err = profileForDeclarationTx(ctx, tx, declarationID, identifier)
		if err != nil {
			return result, err
		}
		payload, err = profileListCommand(commandUUID)
		if err != nil {
			return result, err
		}
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, requestType, action == "withdrawal_observation"); err != nil {
		return result, err
	}
	actionID := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_profile_route_actions(id,assignment_id,generation,action,profile_id,declaration_id,state) VALUES($1,$2,$3,$4,$5,$6,'pending')`, actionID, assignment, generation, action, profileID, nullableUUID(declarationID)); err != nil {
		return result, err
	}
	queue, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolment, assignment, generation, actionID, profileID, declarationID, commandUUID, requestType, payload, now)
	if err != nil {
		return result, err
	}
	if action == "withdrawal_observation" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET pre_observation_queue_id=$2 WHERE id=$1`, actionID, queue); err != nil {
			return result, err
		}
	}
	return result, nil
}
