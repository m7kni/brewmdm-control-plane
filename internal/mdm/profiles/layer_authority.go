package profiles

import (
	"bytes"
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/configvariable"
)

// LayerDelayedAuthorityTx refuses stale work without mutating authority. A
// generation's receipt is not sufficient: all current contributors, group
// evidence and the accepted compile-unit set must still be identical.
func (store *PostgresStore) LayerDelayedAuthorityTx(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, enrolment, assignment uuid.UUID) (bool, error) {
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return false, err
	}
	input, found, err := store.lockRouteInputsTx(ctx, tx, scope, enrolment)
	if err != nil || !found {
		return false, err
	}
	var raw, rawDigest []byte
	var layerGeneration, unitGeneration, acceptedGeneration int64
	var owner, authority, compileUnit, route, targeting string
	var evaluation uuid.UUID
	var receiptDigest, unitDigest []byte
	var present bool
	err = tx.QueryRow(ctx, `SELECT a.layer_generation,unit.authority_generation,head.accepted_generation,a.owner,receipt.authority,unit.compile_unit,a.desired_route,head.targeting,receipt.layer_evaluation_id,receipt.authorised_profile_set_digest,unit.contributors_digest,a.desired_present,profile.raw_profile,profile.raw_sha256,`+commandOwnedLayer+` FROM mdm_profile_assignments a JOIN mdm_profiles profile ON profile.id=COALESCE(a.desired_profile_id,a.effective_profile_id,(SELECT action.profile_id FROM mdm_profile_route_actions action WHERE action.assignment_id=a.id ORDER BY action.generation DESC,action.created_at LIMIT 1)) JOIN mdm_layer_units unit ON unit.profile_assignment_id=a.id AND unit.enrolment_id=a.enrolment_id JOIN mdm_layer_device_state head ON head.enrolment_id=a.enrolment_id JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id AND receipt.assignment_id=a.id AND receipt.generation=a.generation AND receipt.desired_present=a.desired_present AND receipt.desired_profile_id IS NOT DISTINCT FROM a.desired_profile_id WHERE a.id=$1 AND a.enrolment_id=$2 AND a.owner='layer' AND receipt.authority='layer_composition' FOR UPDATE OF a`, assignment, enrolment).Scan(&layerGeneration, &unitGeneration, &acceptedGeneration, &owner, &authority, &compileUnit, &route, &targeting, &evaluation, &receiptDigest, &unitDigest, &present, &raw, &rawDigest, &input.commandOwnedLayer)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if owner != "layer" || authority != "layer_composition" || unitGeneration != layerGeneration || unitGeneration > acceptedGeneration {
		return false, nil
	}
	validator, err := NewValidator(16 << 20)
	if err != nil {
		return false, err
	}
	// The target may regress after an install. Validate bytes against current
	// target only when issuing presence, not while removing the old profile.
	if present {
		profile, err := validator.Validate(raw, input.Target)
		if err != nil || !bytes.Equal(profile.RawSHA256[:], rawDigest) {
			return false, nil
		}
	}
	var evaluationGeneration int64
	if err := tx.QueryRow(ctx, `SELECT generation FROM mdm_layer_evaluations WHERE id=$1 AND enrolment_id=$2 AND status='selected'`, evaluation, enrolment).Scan(&evaluationGeneration); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	if evaluationGeneration != layerGeneration {
		return false, nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT source_assignment_id,source_revision,selector_kind,selector_id,selector_revision,targeting FROM mdm_layer_generation_entries WHERE enrolment_id=$1 AND generation=$2 AND compile_unit=$3 AND desired='present' ORDER BY source_assignment_id`, enrolment, acceptedGeneration, compileUnit)
	if err != nil {
		return false, err
	}
	type entry struct {
		id                              uuid.UUID
		revision                        int64
		selector, selectorID, targeting string
		selectorRevision                *int64
	}
	var refs []LayerSourceRef
	var entries []entry
	for rows.Next() {
		var row entry
		if err := rows.Scan(&row.id, &row.revision, &row.selector, &row.selectorID, &row.selectorRevision, &row.targeting); err != nil {
			rows.Close()
			return false, err
		}
		refs = append(refs, LayerSourceRef{AssignmentID: row.id, Revision: row.revision})
		entries = append(entries, row)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return false, err
	}
	if present && len(refs) == 0 {
		return false, nil
	}
	digest, err := LayerContributorDigest(refs)
	if err != nil {
		return false, nil
	}
	if !bytes.Equal(digest[:], receiptDigest) || !bytes.Equal(digest[:], unitDigest) {
		return false, nil
	}
	var decision RouteDecision
	if present {
		input.Templated = configvariable.HasXMLMarker(raw)
		decision, err = SelectRoute(input)
		if err != nil || !decision.Persistable || string(decision.Route) != route {
			return false, nil
		}
	}
	var standingPlatform *string
	for _, item := range entries {
		var revision int64
		var state, selector string
		var platform *string
		if err := tx.QueryRow(ctx, `SELECT a.current_revision,r.state,a.selector_kind,a.selector_platform FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1 FOR SHARE OF a`, item.id).Scan(&revision, &state, &selector, &platform); err != nil {
			return false, err
		}
		if revision != item.revision || state != "claim" || selector != item.selector {
			return false, nil
		}
		if present && selector == "all-devices" {
			if standingPlatform == nil {
				qualified, err := StandingProfilePlatformTx(ctx, tx, enrolment, input, decision)
				if err != nil {
					return false, err
				}
				standingPlatform = &qualified
			}
			if item.selectorID != item.id.String() || *standingPlatform == "" || (platform != nil && *platform != *standingPlatform) {
				return false, nil
			}
			if platform != nil && *platform == "ios" {
				var exclusions []uuid.UUID
				if err := tx.QueryRow(ctx, `SELECT ARRAY(
 SELECT g.id FROM device_groups g JOIN mdm_standing_profile_exclusions x ON x.group_id=g.id
 WHERE x.assignment_id=$1 ORDER BY g.id FOR SHARE OF g
)`, item.id).Scan(&exclusions); err != nil {
					return false, err
				}
				if len(exclusions) > 0 {
					var excluded bool
					if err := tx.QueryRow(ctx, `SELECT mdm_profile_matches_excluded_group($1,$2)`, enrolment, exclusions).Scan(&excluded); err != nil || excluded {
						return false, err
					}
				}
			}
		}
		if item.selector == "group" && item.targeting != "carried-forward" {
			// A carried head can preserve endpoint claims when correlation is
			// lost, but enrolment membership in the pinned revision was live
			// evidence and must still be current. The scope already holds the
			// active enrolment before we take the group share lock.
			var matched bool
			if err := tx.QueryRow(ctx, `WITH pinned_mdm_member AS (
 SELECT 1 FROM device_group_enrolment_memberships
 WHERE group_id=$1 AND revision=$2 AND enrolment_id=$3
)
SELECT CASE WHEN $4='carried-forward' AND NOT EXISTS(SELECT 1 FROM pinned_mdm_member) THEN true
 ELSE EXISTS(
  SELECT 1 FROM device_groups g JOIN mdm_enrolments enrolment ON enrolment.id=$3
  WHERE g.id=$1 AND g.current_revision=$2 AND (
   (enrolment.enrolment_type='device' AND EXISTS(SELECT 1 FROM pinned_mdm_member)) OR EXISTS(
    SELECT 1 FROM device_group_memberships m
    JOIN mdm_agent_device_correlations corr ON corr.agent_device_id=m.endpoint_id AND corr.status='verified'
    WHERE m.group_id=g.id AND m.revision=g.current_revision AND corr.device_channel_id=enrolment.device_channel_id
   )
  ) FOR SHARE OF g
 ) END`, item.selectorID, item.selectorRevision, enrolment, targeting).Scan(&matched); err != nil {
				return false, err
			}
			if !matched {
				return false, nil
			}
		}
	}
	return true, nil
}
