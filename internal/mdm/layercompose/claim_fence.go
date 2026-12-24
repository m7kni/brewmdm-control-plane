package layercompose

import (
	"context"
	"errors"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ErrStaleLayerClaims = errors.New("MDM layer claimant revisions changed during composition")

func lockLayerUnitsC5(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) error {
	rows, err := tx.Query(ctx, `SELECT compile_unit FROM mdm_layer_units WHERE enrolment_id=$1 ORDER BY compile_unit FOR UPDATE`, enrolment)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var unit string
		if err := rows.Scan(&unit); err != nil {
			return err
		}
	}
	return rows.Err()
}

// C6 locks every selected authority chain after the unit rows (C5), then
// rechecks the revisions returned by the S7 one-statement snapshot. An author
// racing between S7 and C6 must retry the complete transaction, not publish
// a generation whose source revision is already retracted.
func (w *Worker) lockAndVerifyClaims(ctx context.Context, tx pgx.Tx, claims []layerClaim) error {
	ids := map[uuid.UUID]layerClaim{}
	groups := map[uuid.UUID]layerClaim{}
	for _, claim := range claims {
		ids[claim.id] = claim
		if claim.selector == "group" {
			groups[claim.selectorID] = claim
		}
	}
	ordered := make([]uuid.UUID, 0, len(ids))
	for id := range ids {
		ordered = append(ordered, id)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].String() < ordered[j].String() })
	for _, id := range ordered {
		claim := ids[id]
		var revision int64
		var state string
		err := tx.QueryRow(ctx, `SELECT a.current_revision,r.state FROM mdm_layer_assignments a JOIN mdm_layer_assignment_revisions r ON r.assignment_id=a.id AND r.revision=a.current_revision WHERE a.id=$1 FOR SHARE OF a`, id).Scan(&revision, &state)
		if err != nil {
			return err
		}
		if revision != claim.revision || state != "claim" {
			return ErrStaleLayerClaims
		}
	}
	ordered = ordered[:0]
	for id := range groups {
		ordered = append(ordered, id)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].String() < ordered[j].String() })
	// Priority writers take the group row before the priority row. Match that
	// order across all groups, including carried claims.
	for _, id := range ordered {
		var currentRevision int64
		if err := tx.QueryRow(ctx, `SELECT current_revision FROM device_groups WHERE id=$1 FOR SHARE`, id).Scan(&currentRevision); err != nil {
			return err
		}
		claim := groups[id]
		if !claim.carried && (claim.selectorRevision == nil || currentRevision != *claim.selectorRevision) {
			return ErrStaleLayerClaims
		}
	}
	// Canonical order: head (composer.go), then group rows, then priority
	// rows. Worker.Expand takes priority rows before heads, so this lock must
	// not conflict with Expand's FOR NO KEY UPDATE or the two deadlock.
	// FOR KEY SHARE still conflicts with SetGroupPriority's explicit FOR
	// UPDATE, the only writer of priority and priority_revision; any new
	// writer of those columns must take FOR UPDATE first.
	for _, id := range ordered {
		claim := groups[id]
		var priority int
		var revision int64
		if err := tx.QueryRow(ctx, `SELECT priority,priority_revision FROM mdm_layer_group_priorities WHERE group_id=$1 FOR KEY SHARE`, id).Scan(&priority, &revision); err != nil {
			return err
		}
		if claim.priority == nil || claim.priorityRevision == nil || priority != *claim.priority || revision != *claim.priorityRevision {
			return ErrStaleLayerClaims
		}
	}
	return nil
}
