package profiles

import (
	"bytes"
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// scheduleAssignmentTx starts only a current generation with no conflicting
// action. A terminal predecessor is insufficient until its observation clears
// blocking_predecessor_queue_id.
func (store *PostgresStore) scheduleAssignmentTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if valid, err := store.validateDelayedAssignmentTx(ctx, tx, scope, enrolment, assignment); err != nil || !valid {
		return err
	}
	var generation int64
	var present bool
	var route, identifier string
	var profileID uuid.UUID
	var raw []byte
	var declaration *uuid.UUID
	err := tx.QueryRow(ctx, `SELECT assignment.generation,assignment.desired_present,assignment.desired_route,assignment.profile_identifier,profile.id,profile.raw_profile,assignment.profile_declaration_id
FROM mdm_profile_assignments assignment JOIN mdm_profiles profile ON profile.id=COALESCE(assignment.desired_profile_id,assignment.effective_profile_id,(SELECT action.profile_id FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id ORDER BY action.generation DESC,action.created_at LIMIT 1))
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation
WHERE assignment.id=$1 AND assignment.enrolment_id=$2 AND assignment.blocking_predecessor_queue_id IS NULL
AND NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id AND action.generation=assignment.generation AND action.action<>'predecessor_observation')
AND NOT EXISTS(SELECT 1 FROM mdm_layer_units unit JOIN mdm_layer_device_state head USING(enrolment_id)
 JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation AND entry.compile_unit=unit.compile_unit
 WHERE unit.profile_assignment_id=assignment.id AND assignment.desired_present AND entry.desired='present'
 AND entry.selector_kind='group' AND entry.targeting='carried-forward')
FOR UPDATE OF assignment`, assignment, enrolment).Scan(&generation, &present, &route, &identifier, &profileID, &raw, &declaration)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	commandUUID := uuid.NewString()
	action, requestType, state := "install", "InstallProfile", "imperative_install_pending"
	payload, err := installProfileCommand(commandUUID, raw)
	if err != nil {
		return err
	}
	declarationID := uuid.Nil
	if declaration != nil {
		declarationID = *declaration
	}
	if !present {
		action, requestType, state = "remove", "RemoveProfile", "imperative_remove_pending"
		payload, err = removeProfileCommand(commandUUID, identifier)
		if err != nil {
			return err
		}
	}
	if declarationID != uuid.Nil && (!present || route == "imperative") {
		action, requestType, state = "withdrawal_observation", "ProfileList", "declarative_withdrawal_observation_pending"
		profileID, err = profileForDeclarationTx(ctx, tx, declarationID, identifier)
		if err != nil {
			return err
		}
		payload, err = profileListCommand(commandUUID)
		if err != nil {
			return err
		}
	}
	if present && route == "declarative" {
		action, requestType, state = "declarative_apply", "DeclarativeManagement", "declarative_apply_pending"
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, requestType, action == "withdrawal_observation"); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	if action == "declarative_apply" {
		if !store.routing.DeclarativeEnabled || !store.routing.ProfileHostReady || store.routing.ProfileOrigin == "" {
			return nil
		}
		input, found, err := store.lockRouteInputsTx(ctx, tx, scope, enrolment)
		if err != nil || !found {
			return err
		}
		if err := loadPresentation(ctx, tx, assignment, &input); err != nil {
			return err
		}
		declarationID, err = store.publishProfile(ctx, tx, scope, enrolment, assignment, profileID, declarationID, input, raw, false)
		if err != nil {
			return err
		}
		var token string
		if err := tx.QueryRow(ctx, `SELECT declarations_token FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1`, enrolment).Scan(&token); err != nil {
			return err
		}
		payload, err = declarative.DeclarativeManagementCommand(commandUUID, token, nowUTC())
		if err != nil {
			return err
		}
	}
	actionID := uuid.New()
	if _, err := tx.Exec(ctx, insertProfileRouteAction, actionID, assignment, generation, action, profileID, nullableUUID(declarationID)); err != nil {
		return err
	}
	queueID, err := enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("standing profile assignment"), enrolment, assignment, generation, actionID, profileID, declarationID, commandUUID, requestType, payload, nowUTC())
	if err != nil {
		return err
	}
	if action == "withdrawal_observation" {
		if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET pre_observation_queue_id=$2 WHERE id=$1`, actionID, queueID); err != nil {
			return err
		}
	}
	if action == "remove" {
		if err := store.recordQueuedRemovalTx(ctx, tx, enrolment, assignment, identifier, commandUUID); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_profile_assignments SET profile_declaration_id=$3,transition_state=$4,updated_at=clock_timestamp() WHERE id=$1 AND generation=$2`, assignment, generation, nullableUUID(declarationID), state)
	return err
}

// Delayed work must still match the immutable authorization, exact bytes, and
// current target/route in this transaction. No receipt is widened or rewritten;
// changed route inputs are left to the generation-owning reconciler.
func (store *PostgresStore) validateDelayedAssignmentTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, err
	}
	var owner string
	if err := tx.QueryRow(ctx, `SELECT owner FROM mdm_profile_assignments WHERE id=$1 AND enrolment_id=$2`, assignment, enrolment).Scan(&owner); errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if owner == "layer" {
		return store.LayerDelayedAuthorityTx(ctx, tx, scope, enrolment, assignment)
	}
	if owner == "patcher" {
		return store.patcherDelayedAuthorityTx(ctx, tx, scope, enrolment, assignment)
	}
	if owner != "direct" {
		return false, nil
	}
	input, found, err := store.lockRouteInputsTx(ctx, tx, scope, enrolment)
	if err != nil || !found {
		return false, err
	}
	var present bool
	var route, authority string
	var raw, digest, authorisedSet []byte
	err = tx.QueryRow(ctx, `SELECT assignment.desired_present,assignment.desired_route,receipt.authority,receipt.authorised_profile_set_digest,profile.raw_profile,profile.raw_sha256
FROM mdm_profile_assignments assignment
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation AND receipt.desired_present=assignment.desired_present AND receipt.desired_profile_id IS NOT DISTINCT FROM assignment.desired_profile_id
JOIN mdm_profiles profile ON profile.id=COALESCE(assignment.desired_profile_id,assignment.effective_profile_id,(SELECT action.profile_id FROM mdm_profile_route_actions action WHERE action.assignment_id=assignment.id ORDER BY action.generation DESC,action.created_at LIMIT 1))
WHERE assignment.id=$1 AND assignment.enrolment_id=$2 FOR UPDATE OF assignment`, assignment, enrolment).Scan(&present, &route, &authority, &authorisedSet, &raw, &digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return false, err
	}
	profile, err := validator.Validate(raw, input.Target)
	if err != nil || !bytes.Equal(profile.RawSHA256[:], digest) {
		return false, nil
	}
	if err := loadPresentation(ctx, tx, assignment, &input); err != nil {
		return false, err
	}
	currentSet, err := delayedProfileAuthorityUnion(ctx, tx, validator, enrolment, assignment, profile, input.Target, input.VisibleName != "")
	if err != nil {
		if errors.Is(err, ErrInvalidDelivery) {
			return false, nil
		}
		return false, err
	}
	if (authority != "operations.create" && authority != "native_owner") || !bytes.Equal(authorisedSet, currentSet[:]) {
		return false, nil
	}
	if present {
		input.Templated = configvariable.HasXMLMarker(raw)
		decision, err := SelectRoute(input)
		if err != nil || !decision.Persistable || string(decision.Route) != route {
			return false, nil
		}
	}
	return true, nil
}
