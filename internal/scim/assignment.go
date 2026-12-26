package scim

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// ReconcileAllAssignments applies every current directory match inside the
// caller's startup transaction. The caller owns the release lock and marker.
func ReconcileAllAssignments(ctx context.Context, tx pgx.Tx) error {
	if err := secrettarget.LockGroupWriter(ctx, tx); err != nil {
		return err
	}
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT s.id::text FROM scim_identities s JOIN oidc_connections c ON c.id=s.connection_id AND c.state='active' ORDER BY s.user_id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return err
	}
	service := Service{auditor: audit.NewPostgresAppender()}
	return service.lockAndRecomputeRoles(ctx, tx, ids, "startup", "", now)
}

// Reconcile by role identity, so adding or removing a different role cannot
// rotate the assignment ID or recreate consumed first-use evidence.
func (service *Service) applyAssignments(ctx context.Context, tx pgx.Tx, m directoryMember, connection uuid.UUID, next []directoryAssignment, actorKind, actorID string, now time.Time) error {
	prior, err := secrettarget.ReadNameProtection(ctx, tx)
	if err != nil {
		return ErrUnavailable
	}
	for _, old := range m.Current {
		if slices.ContainsFunc(next, old.sameRole) {
			continue
		}
		tag, err := tx.Exec(ctx, `DELETE FROM access_assignments WHERE id=$1 AND user_id=$2`, old.ID, m.User)
		if err != nil || tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
	}
	var closeActor uuid.NullUUID
	for _, a := range next {
		var old directoryAssignment
		if i := slices.IndexFunc(m.Current, a.sameRole); i >= 0 {
			old = m.Current[i]
		}
		if !a.equal(old) {
			setter, err := service.writeAssignment(ctx, tx, m, connection, old, a, now)
			if err != nil {
				return err
			}
			if setter.Valid {
				closeActor = setter
			}
		}
	}
	if !closeActor.Valid && actorKind == "browser-user" {
		if id, err := uuid.Parse(actorID); err == nil {
			closeActor = uuid.NullUUID{UUID: id, Valid: true}
		}
	}
	// Recheck pending renames once against the complete set, never an intermediate edit.
	if closeActor.Valid {
		if err := prior.CloseRenamesAfterScopeChange(ctx, tx, closeActor.UUID, m.User, now); err != nil {
			return ErrUnavailable
		}
	}
	return secrettarget.PublishAccessChange(ctx, tx)
}

func (service *Service) writeAssignment(ctx context.Context, tx pgx.Tx, m directoryMember, connection uuid.UUID, old, a directoryAssignment, now time.Time) (uuid.NullUUID, error) {
	var setter uuid.NullUUID
	var at *time.Time
	custom := uuid.NullUUID{UUID: a.CustomRoleID, Valid: a.CustomRoleID != uuid.Nil}
	if a.Limited {
		if err := checkScopeGroups(ctx, tx, a.choice().Scope); err != nil {
			return uuid.NullUUID{}, err
		}
		// Attribute the union to the latest standing policy for this role, never
		// to a provisioning credential or the editor of an unrelated mapping.
		err := tx.QueryRow(ctx, `SELECT m.configured_by_user_id FROM scim_group_memberships gm
 JOIN scim_group_role_mappings m USING(connection_id,external_group_id)
 WHERE gm.connection_id=$1 AND gm.scim_identity_id=$2 AND m.role=$3 AND m.custom_role_id IS NOT DISTINCT FROM $4
 ORDER BY m.updated_at DESC,m.external_group_id COLLATE "C" LIMIT 1`, connection, m.SCIM, a.Role, custom).Scan(&setter)
		if err != nil {
			return uuid.NullUUID{}, ErrUnavailable
		}
		at = &now
	}
	var event uuid.NullUUID
	if old.Source != "scim" {
		key, err := audit.AppendRoleAssignment(ctx, tx, service.auditor, audit.RoleAssignment{User: m.User, Connection: connection, Identity: m.Identity, Source: "directory", Role: authz.Role(a.Role), CustomRole: a.CustomRoleID})
		if err != nil {
			return uuid.NullUUID{}, ErrUnavailable
		}
		event = uuid.NullUUID{UUID: key, Valid: true}
	}
	var err error
	var id uuid.UUID
	if old.ID != uuid.Nil {
		err = tx.QueryRow(ctx, `UPDATE access_assignments SET role_source='scim',current_role_event_id=coalesce($3,current_role_event_id),
 limited=$4,set_by_user_id=$5,set_at=$6 WHERE user_id=$1 AND id=$2 RETURNING id`, m.User, old.ID, event, a.Limited, setter, at).Scan(&id)
	} else {
		err = tx.QueryRow(ctx, `INSERT INTO access_assignments(user_id,role,role_source,current_role_event_id,limited,set_by_user_id,set_at,custom_role_id)
 VALUES ($1,$2,'scim',$3,$4,$5,$6,$7) RETURNING id`, m.User, a.Role, event, a.Limited, setter, at, custom).Scan(&id)
	}
	if err != nil {
		return uuid.NullUUID{}, ErrUnavailable
	}
	if old.Limited {
		if _, err := tx.Exec(ctx, `DELETE FROM access_assignment_groups WHERE assignment_id=$1`, id); err != nil {
			return uuid.NullUUID{}, ErrUnavailable
		}
	}
	if a.Limited {
		if _, err := tx.Exec(ctx, `INSERT INTO access_assignment_groups (assignment_id,group_id) SELECT $1,unnest($2::uuid[])`, id, a.Groups); err != nil {
			return uuid.NullUUID{}, ErrUnavailable
		}
	}
	return setter, nil
}
