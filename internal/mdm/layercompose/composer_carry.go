package layercompose

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Carry only accepted endpoint-based claims whose live group membership is
// now unobservable. Enrolment membership is authoritative without correlation,
// so removing it from a group must revoke rather than carry that claim.
// Retracted or revised claims still drop even when correlation is unavailable.
func (w *Worker) loadCarriedClaims(ctx context.Context, tx pgx.Tx, accepted uuid.UUID, liveGroups map[uuid.UUID]bool) ([]layerClaim, error) {
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT claim_inputs FROM mdm_layer_evaluations WHERE id=$1 AND status='selected'`, accepted).Scan(&raw); err != nil {
		return nil, err
	}
	var inputs []claimInput
	if err := json.Unmarshal(raw, &inputs); err != nil {
		return nil, err
	}
	pinned := map[uuid.UUID]claimInput{}
	for _, input := range inputs {
		if input.SelectorKind == "group" && input.SelectorRevision != nil && input.AssignmentID != uuid.Nil && !input.MDMMembership && !liveGroups[input.SelectorID] {
			pinned[input.AssignmentID] = input
		}
	}
	if len(pinned) == 0 {
		return nil, nil
	}
	ids := make([]uuid.UUID, 0, len(pinned))
	for id := range pinned {
		ids = append(ids, id)
	}
	rows, err := tx.Query(ctx, `SELECT a.id,r.revision,a.selector_kind,a.authoring_kind,r.state,a.group_id,p.priority,p.priority_revision,r.profile_id,coalesce(profile.profile_identifier,''),coalesce(profile.profile_uuid::text,''),profile.raw_profile,profile.raw_sha256,coalesce(profile.payload_types,ARRAY[]::text[]),r.absent_keys FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision LEFT JOIN mdm_layer_group_priorities p ON p.group_id=a.group_id LEFT JOIN mdm_profiles profile ON profile.id=r.profile_id WHERE a.id=ANY($1) AND a.selector_kind='group' ORDER BY a.id`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var claims []layerClaim
	for rows.Next() {
		var c layerClaim
		if err := rows.Scan(&c.id, &c.revision, &c.selector, &c.authoring, &c.state, &c.selectorID, &c.priority, &c.priorityRevision, &c.profileID, &c.identifier, &c.profileUUID, &c.raw, &c.rawDigest, &c.payloadTypes, &c.absent); err != nil {
			return nil, err
		}
		prior, exists := pinned[c.id]
		if !exists || c.state != "claim" || c.revision != prior.Revision {
			continue
		}
		// Keep the claim in the committed rejected-priority-unset
		// evaluation; returning here would skip citations and risk audit.
		c.selectorRevision = prior.SelectorRevision
		c.carried = true
		claims = append(claims, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	var enrolment uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT enrolment_id FROM mdm_layer_evaluations WHERE id=$1 AND status='selected'`, accepted).Scan(&enrolment); err != nil {
		return nil, err
	}
	if err := bindFileVaultClaims(ctx, tx, enrolment, claims); err != nil {
		return nil, err
	}
	if len(claims) > len(pinned) {
		return nil, errors.New("duplicate carried layer claim")
	}
	return claims, nil
}
