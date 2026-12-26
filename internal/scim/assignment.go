package scim

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
)

// applyAssignment runs only when role, provenance or effective scope changed.
// A replay must not resurrect first-use evidence consumed at sign-in or expired
// by retention. Keep the assignment key stable across changes to its limits.
func (service *Service) applyAssignment(ctx context.Context, tx pgx.Tx, m directoryMember, connection uuid.UUID, role ProvisionedRole, scope MappingScope, actorKind, actorID string, now time.Time) error {
	if role == "" {
		tag, err := tx.Exec(ctx, `DELETE FROM access_assignments WHERE id=$1 AND user_id=$2`, m.Assignment, m.User)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
		if m.Scope.Limited && secrettarget.PublishAccessChange(ctx, tx) != nil {
			return ErrUnavailable
		}
		return nil
	}
	var prior secrettarget.NameProtection
	var setter uuid.NullUUID
	var at *time.Time
	if scope.Limited {
		if err := checkScopeGroups(ctx, tx, scope); err != nil {
			return err
		}
		var err error
		prior, err = secrettarget.ReadNameProtection(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		// The standing policy is set by the administrator, never the SCIM
		// credential. For a union use the most recently configured winner.
		if actorKind == "scim-credential" {
			err = tx.QueryRow(ctx, `SELECT m.configured_by_user_id FROM scim_group_memberships gm
 JOIN scim_group_role_mappings m USING(connection_id,external_group_id)
 WHERE gm.connection_id=$1 AND gm.scim_identity_id=$2 AND m.role=$3
 ORDER BY m.updated_at DESC,m.external_group_id COLLATE "C" LIMIT 1`, connection, m.SCIM, role).Scan(&setter)
			if err != nil {
				return ErrUnavailable
			}
		} else {
			setter = uuid.NullUUID{UUID: uuid.MustParse(actorID), Valid: true}
		}
		at = &now
	}
	event, err := audit.AppendRoleAssignment(ctx, tx, service.auditor, audit.RoleAssignment{User: m.User, Connection: connection, Identity: m.Identity, Source: "directory", Role: authz.Role(role)})
	if err != nil {
		return ErrUnavailable
	}
	var id uuid.UUID
	if m.Assignment.Valid {
		err = tx.QueryRow(ctx, `UPDATE access_assignments SET role=$2,custom_role_id=NULL,role_source='scim',current_role_event_id=$3,
 limited=$4,set_by_user_id=$5,set_at=$6 WHERE user_id=$1 AND id=$7 RETURNING id`, m.User, role, event, scope.Limited, setter, at, m.Assignment.UUID).Scan(&id)
	} else {
		err = tx.QueryRow(ctx, `INSERT INTO access_assignments (user_id,role,role_source,current_role_event_id,limited,set_by_user_id,set_at)
 VALUES ($1,$2,'scim',$3,$4,$5,$6) RETURNING id`, m.User, role, event, scope.Limited, setter, at).Scan(&id)
	}
	if err != nil {
		return ErrUnavailable
	}
	if m.Scope.Limited {
		if _, err := tx.Exec(ctx, `DELETE FROM access_assignment_groups WHERE assignment_id=$1`, id); err != nil {
			return ErrUnavailable
		}
	}
	if scope.Limited {
		if _, err := tx.Exec(ctx, `INSERT INTO access_assignment_groups (assignment_id,group_id) SELECT $1,unnest($2::uuid[])`, id, scope.GroupIDs); err != nil {
			return ErrUnavailable
		}
		if err := prior.CloseRenamesAfterScopeChange(ctx, tx, setter.UUID, m.User, now); err != nil {
			return ErrUnavailable
		}
	}
	if (scope.Limited || m.Scope.Limited) && secrettarget.PublishAccessChange(ctx, tx) != nil {
		return ErrUnavailable
	}
	return nil
}
