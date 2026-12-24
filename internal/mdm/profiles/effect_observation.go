package profiles

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// The target and issued-right predicates are read again at each command and
// result boundary. A previous probe's authority cannot authorize the next one.
func validateProfileCommandTargetTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, command string, requireSource bool) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	var target schema.Target
	var rights int64
	err := tx.QueryRow(ctx, `SELECT rights.rights_mask
FROM mdm_enrolments enrolment JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
JOIN mdm_issued_access_rights rights ON rights.enrolment_id=enrolment.id
WHERE enrolment.id=$1 AND enrolment.enabled AND NOT enrolment.checked_out
`, enrolment).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	target, err = validationtarget.Read(ctx, mdmdb.New(tx), enrolment)
	if err != nil {
		return err
	}
	return profileCommandTarget(rights, target, command, requireSource)
}

// profileCommandTarget judges one command against a target's persisted facts and
// the access rights issued to it.
func profileCommandTarget(rights int64, target schema.Target, command string, requireSource bool) error {
	if err := schema.Validate(schema.FamilyCommand, command, target); err != nil {
		return ErrForbidden
	}
	if requireSource {
		if target.Channel != "device" {
			return ErrForbidden
		}
		if err := schema.ValidateKey(schema.FamilyCommand, "ProfileList", "response.ProfileList.ProfileListItem.Source", target); err != nil {
			return ErrForbidden
		}
	}
	right, err := schema.RequiredAccessRight(command, target)
	if err != nil {
		return ErrForbidden
	}
	if command == "ProfileList" && right != "AllowInspection" {
		return ErrForbidden
	}
	if (command == "InstallProfile" || command == "RemoveProfile") && right != "AllowInstallationRemoval" {
		return ErrForbidden
	}
	if right != "" && !schema.AllowsAccessRight(rights, right) {
		return ErrForbidden
	}
	return nil
}

func (store *PostgresStore) enqueueEffectObservation(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, owned ownedProfileResult, action string) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if err := validateProfileCommandTargetTx(ctx, tx, scope, enrolment, "ProfileList", action == "declarative_observation" || (action == "predecessor_observation" && owned.declarationID != uuid.Nil)); err != nil {
		if errors.Is(err, ErrForbidden) {
			return nil
		}
		return err
	}
	actionID, commandUUID := uuid.New(), uuid.NewString()
	payload, err := profileListCommand(commandUUID)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, insertProfileRouteAction, actionID, owned.assignmentID, owned.generation, action, owned.profileID, nullableUUID(owned.declarationID)); err != nil {
		return err
	}
	_, err = enqueueProfileCommand(ctx, store, tx, scope, commandorigin.Automatic("profile observation"), enrolment, owned.assignmentID, owned.generation, actionID, owned.profileID, owned.declarationID, commandUUID, "ProfileList", payload, nowUTC())
	return err
}

func (store *PostgresStore) advanceEffectObservation(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, owned ownedProfileResult, ownership ProfileListOwnership) error {
	var enrolment uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_profile_assignments WHERE id=$1`, owned.assignmentID).Scan(&enrolment); err != nil {
		return err
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	match := (owned.action == "install_observation" && ownership == ProfileListNoSource) || (owned.action == "remove_observation" && ownership == ProfileListAbsent) || (owned.action == "declarative_observation" && ownership == ProfileListDDMSource)
	if !match {
		return nil
	}
	if owned.action == "declarative_observation" {
		valid, err := profileDeclarationChainCurrentTx(ctx, tx, owned.assignmentID, owned.actionID)
		if err != nil {
			return err
		}
		if !valid {
			return nil
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_profile_route_actions SET state='acknowledged',profile_list_ownership=$2,updated_at=clock_timestamp() WHERE id=$1`, owned.actionID, string(ownership)); err != nil {
		return err
	}
	if owned.action == "remove_observation" {
		_, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=NULL,effective_route=NULL,transition_state='absent',updated_at=clock_timestamp() WHERE id=$1 AND generation=$2 AND NOT desired_present`, owned.assignmentID, owned.generation)
		return err
	}
	route := "imperative"
	if owned.action == "declarative_observation" {
		route = "declarative"
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=$3,effective_route=$4,transition_state='effective',retry_after=NULL,updated_at=clock_timestamp() WHERE id=$1 AND generation=$2 AND desired_present AND desired_profile_id=$3 AND desired_route=$4`, owned.assignmentID, owned.generation, owned.profileID, route)
	return err
}
