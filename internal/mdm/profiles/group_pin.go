package profiles

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
)

// RequireMutableGroupPinTx rejects console and agent edits to Git-owned pins.
// Writers must hold the assignment row lock until their transaction ends.
func RequireMutableGroupPinTx(ctx context.Context, tx pgx.Tx, assignment uuid.UUID) error {
	return codeownership.RequireBrowserMutableTx(ctx, tx, "profile_assignment", assignment)
}

// GuardGroupProfileIdentityTx serialises writers adding an identity to a group.
// Take any library identifier lock first, then the existing assignment row,
// then this identity lock. Never lock competing assignments here: withdrawal
// may retract several assignments in one transaction.
func GuardGroupProfileIdentityTx(ctx context.Context, tx pgx.Tx, groupID uuid.UUID, identifier string, exclude uuid.UUID) error {
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.layer.group-profile-identity.v1:"+groupID.String()+":"+identifier); err != nil {
		return err
	}
	// A separate statement sees the preceding writer's commit under READ COMMITTED.
	var collision bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
SELECT 1 FROM mdm_layer_assignments assignment
JOIN mdm_layer_assignment_revisions revision ON revision.assignment_id=assignment.id AND revision.revision=assignment.current_revision
JOIN mdm_profiles profile ON profile.id=revision.profile_id
WHERE assignment.selector_kind='group' AND assignment.group_id=$1 AND assignment.authoring_kind='profile'
AND assignment.id<>$2 AND revision.state='claim' AND profile.profile_identifier=$3
)`, groupID, exclude, identifier).Scan(&collision)
	if err != nil {
		return err
	}
	if collision {
		return ErrConflict
	}
	return nil
}
