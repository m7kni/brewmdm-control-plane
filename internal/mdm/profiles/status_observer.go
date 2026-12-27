package profiles

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

// ObserveDeclarationStatus consumes only a newly accepted native report. An
// exact active/valid token starts a fresh ownership observation; status omission
// or inactive status never withdraws a profile and ACK never supplies effect.
func (store *PostgresStore) ObserveDeclarationStatus(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment uuid.UUID, projection declarative.StatusProjection) error {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return err
	}
	if projection.DroppedTally != 0 {
		return nil
	}
	for _, fact := range projection.Facts {
		if fact.Path != "management.declarations" {
			continue
		}
		var report struct {
			Configurations []profileDeclarationStatus `json:"configurations"`
		}
		if err := json.Unmarshal(fact.Value, &report); err != nil {
			return nil
		}
		seen := map[string]bool{}
		for _, item := range report.Configurations {
			if item.Identifier == "" || seen[item.Identifier] {
				return nil
			}
			seen[item.Identifier] = true
		}
		for _, item := range report.Configurations {
			refusal := item.refusal()
			if item.Token == "" || (refusal == "" && (!item.Active || item.Valid != "valid")) {
				continue
			}
			var owned ownedProfileResult
			err := tx.QueryRow(ctx, `SELECT assignment.id,assignment.generation,action.id,action.profile_id,action.declaration_id
FROM mdm_profile_assignments assignment JOIN mdm_profile_route_actions action ON action.assignment_id=assignment.id AND action.generation=assignment.generation AND action.action='declarative_apply'
JOIN mdm_declarations declaration ON declaration.id=action.declaration_id AND declaration.id=assignment.profile_declaration_id
JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id
WHERE assignment.enrolment_id=$1 AND assignment.desired_present AND assignment.desired_route='declarative'
AND assignment.desired_profile_id=action.profile_id AND assignment.blocking_predecessor_queue_id IS NULL
AND declaration.origin='profile_route' AND declaration.identifier=$2 AND revision.server_token=$3 AND action.declaration_server_token=$3
AND (assignment.owner<>'layer' OR EXISTS(SELECT 1 FROM mdm_profile_command_ownership owned WHERE owned.action_id=action.id))
AND ($4 OR NOT EXISTS(SELECT 1 FROM mdm_profile_route_actions observation WHERE observation.assignment_id=assignment.id AND observation.generation=assignment.generation AND observation.action='declarative_observation'))
FOR UPDATE OF assignment,action`, enrolment, item.Identifier, item.Token, refusal != "").Scan(&owned.assignmentID, &owned.generation, &owned.actionID, &owned.profileID, &owned.declarationID)
			if errors.Is(err, pgx.ErrNoRows) {
				continue
			}
			if err != nil {
				return err
			}
			if refusal != "" {
				// Refusal is evidence about this revision, not a removal or a
				// command failure. A later valid report can still prove effect.
				if _, err := tx.Exec(ctx, `WITH failed AS (
UPDATE mdm_profile_assignments SET transition_state='failed',updated_at=clock_timestamp()
WHERE id=$1 AND transition_state IN ('declarative_apply_pending','failed') RETURNING id)
UPDATE mdm_profile_route_actions SET declaration_refusal=$3,updated_at=clock_timestamp()
WHERE id=$2 AND assignment_id IN (SELECT id FROM failed)`, owned.assignmentID, owned.actionID, refusal); err != nil {
					return err
				}
				continue
			}
			valid, err := profileDeclarationChainCurrentTx(ctx, tx, owned.assignmentID, owned.actionID)
			if err != nil {
				return err
			}
			if !valid {
				continue
			}
			if err := store.enqueueEffectObservation(ctx, tx, scope, enrolment, owned, "declarative_observation"); err != nil {
				return err
			}
		}
	}
	return nil
}

// The same complete chain is required both when issuing the device-causal
// ProfileList challenge and when accepting its response. Configuration status
// alone cannot attest to the route's activation or a superseding generation, and
// a fact reported before a wipe and re-enrolment is not current evidence even
// when its tokens match (AGENT-NOTES.md, "MDM authentication-generation evidence").
func profileDeclarationChainCurrentTx(ctx context.Context, tx pgx.Tx, assignmentID, actionID uuid.UUID) (bool, error) {
	var configurationIdentifier, configurationToken, activationIdentifier, activationToken string
	var assetID, assetToken string
	var value []byte
	err := tx.QueryRow(ctx, `SELECT declaration.identifier,revision.server_token,activation.identifier,activation_revision.server_token,fact.value,
 COALESCE(revision.payload->>'ProfileAssetReference',''),COALESCE(action.asset_server_token,'')
FROM mdm_profile_assignments assignment JOIN mdm_profile_route_actions action ON action.id=$2 AND action.assignment_id=assignment.id AND action.generation=assignment.generation
JOIN mdm_declarations declaration ON declaration.id=assignment.profile_declaration_id AND declaration.id=action.declaration_id AND declaration.origin='profile_route'
JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id AND revision.server_token=action.declaration_server_token
JOIN mdm_declarations activation ON activation.identifier=declaration.identifier||'.activation' AND activation.origin='profile_route' AND activation.declaration_type='com.apple.activation.simple'
JOIN mdm_declaration_revisions activation_revision ON activation_revision.id=activation.current_revision_id
JOIN mdm_declaration_assignments activation_assignment ON activation_assignment.declaration_id=activation.id AND activation_assignment.enrolment_id=assignment.enrolment_id
JOIN mdm_declaration_assignments configuration_assignment ON configuration_assignment.declaration_id=declaration.id AND configuration_assignment.enrolment_id=assignment.enrolment_id
JOIN mdm_declaration_status_facts fact ON fact.enrolment_id=assignment.enrolment_id AND fact.path='management.declarations'
AND `+statusfacts.UsableStatusFactPredicate("fact")+`
WHERE ((action.asset_server_token IS NULL AND NOT (revision.payload ? 'ProfileAssetReference')) OR EXISTS (
 SELECT 1 FROM mdm_declarations asset JOIN mdm_declaration_revisions ar ON ar.id=asset.current_revision_id
 JOIN mdm_declaration_assignments aa ON aa.declaration_id=asset.id AND aa.enrolment_id=assignment.enrolment_id
 WHERE asset.identifier=revision.payload->>'ProfileAssetReference' AND asset.origin='profile_route' AND ar.server_token=action.asset_server_token))
 AND assignment.id=$1 AND assignment.desired_present AND assignment.desired_route='declarative' AND assignment.desired_profile_id=action.profile_id`, assignmentID, actionID).Scan(&configurationIdentifier, &configurationToken, &activationIdentifier, &activationToken, &value, &assetID, &assetToken)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var report struct {
		Assets         []profileDeclarationStatus `json:"assets"`
		Activations    []profileDeclarationStatus `json:"activations"`
		Configurations []profileDeclarationStatus `json:"configurations"`
	}
	if json.Unmarshal(value, &report) != nil {
		return false, nil
	}
	return (assetID == "" || exactProfileDeclarationStatus(report.Assets, assetID, assetToken)) && exactProfileDeclarationStatus(report.Activations, activationIdentifier, activationToken) && exactProfileDeclarationStatus(report.Configurations, configurationIdentifier, configurationToken), nil
}

type profileDeclarationStatus struct {
	Identifier string `json:"identifier"`
	Token      string `json:"server-token"`
	Active     bool   `json:"active"`
	Valid      string `json:"valid"`
	Reasons    []struct {
		Code string `json:"code"`
	} `json:"reasons"`
}

// Only known codes reach delivery readers. Device descriptions, details and
// arbitrary strings can contain profile values. Inactivity alone is not refusal.
func (item profileDeclarationStatus) refusal() string {
	var reason string
	if item.Valid == "invalid" {
		reason = "Invalid declaration"
	}
	for _, r := range item.Reasons {
		switch r.Code {
		case "Error.ConfigurationCannotBeApplied", "Error.ConfigurationIsInvalid", "Error.NotSupported", "Error.InstallFailed", "Error.DownloadFailed":
			return r.Code
		}
		if strings.HasPrefix(r.Code, "Error.") {
			reason = "Declaration could not be applied"
		}
	}
	return reason
}

func exactProfileDeclarationStatus(items []profileDeclarationStatus, identifier, token string) bool {
	count := 0
	valid := false
	for _, item := range items {
		if item.Identifier != identifier {
			continue
		}
		count++
		valid = item.Token == token && item.Active && item.Valid == "valid" && item.refusal() == ""
		for _, reason := range item.Reasons {
			if strings.HasPrefix(reason.Code, "Info.NotReferencedBy") {
				valid = false
			}
		}
	}
	return count == 1 && valid
}
