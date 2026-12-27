package oidc

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
)

type roleUse struct {
	event, actor, custom uuid.NullUUID
	role                 authz.Role
	source               string
	matches, directory   bool
}

// pendingRoleUses checks the whole set under the connection, identity and
// user locks, before minting a session or consuming any first-use pointers.
func pendingRoleUses(ctx context.Context, tx pgx.Tx, connection uuid.UUID, identity lockedOIDCIdentity) ([]uuid.UUID, error) {
	rows, err := tx.Query(ctx, `SELECT x.current_role_event_id,x.role,x.custom_role_id,a.actor_user_id,COALESCE(a.data->>'source',''),
 (a.event_type='user.role-assigned' AND a.subject_id=u.id
 AND a.data->>'connectionId'=$2::uuid::text
 AND CASE WHEN $4 THEN a.data->>'pendingUserId'=u.id::text ELSE a.data->>'identityId'=$3::uuid::text END
 AND CASE WHEN x.custom_role_id IS NULL THEN a.data->>'preset'=x.role ELSE a.data->>'customRoleId'=x.custom_role_id::text END
 AND CASE WHEN a.data->>'source'='directory' THEN x.role_source='scim'
 ELSE x.role_source='local' AND a.data->>'source' IN ('explicit','edit') END) IS TRUE,
 x.role_source IS NOT DISTINCT FROM 'scim' OR EXISTS (SELECT 1 FROM scim_identities s WHERE s.user_id=u.id AND s.connection_id=$2
 AND (NOT s.active OR s.oidc_identity_id<>$3 OR x.role_source IS DISTINCT FROM 'local'))
 FROM users u JOIN access_assignments x ON x.user_id=u.id LEFT JOIN audit_events a ON a.id=x.current_role_event_id
 WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL ORDER BY x.custom_role_id,x.id`, identity.userID, connection, identity.identityID, identity.boundEmail)
	if err != nil {
		return nil, unavailable(obs.CauseIdentityLookupFailed)
	}
	uses, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (roleUse, error) {
		var u roleUse
		err := row.Scan(&u.event, &u.role, &u.custom, &u.actor, &u.source, &u.matches, &u.directory)
		return u, err
	})
	if err != nil || len(uses) == 0 {
		return nil, unavailable(obs.CauseIdentityLookupFailed)
	}
	var pending []uuid.UUID
	checkedDirectory := false
	for _, u := range uses {
		if u.directory && !checkedDirectory {
			current, err := scim.MatchesCurrentMapping(ctx, tx, connection, identity.identityID, identity.userID)
			if err != nil || !current {
				return nil, unavailable(obs.CauseUserInactive)
			}
			checkedDirectory = true
		}
		if u.event.Valid {
			if !u.matches {
				return nil, unavailable(obs.CauseUserInactive)
			}
			pending = append(pending, u.event.UUID)
		}
		if u.role == authz.Custom {
			if !u.custom.Valid {
				return nil, unavailable(obs.CauseUserInactive)
			}
			if u.source == "explicit" {
				if err := access.RecheckCustomPreassignment(ctx, tx, u.actor.UUID, u.custom.UUID); err != nil {
					return nil, unavailable(obs.CauseUserInactive)
				}
			} else {
				var live uuid.UUID
				if err := tx.QueryRow(ctx, `SELECT id FROM custom_roles WHERE id=$1 AND retired_at IS NULL FOR SHARE`, u.custom.UUID).Scan(&live); err != nil {
					return nil, unavailable(obs.CauseUserInactive)
				}
			}
		} else if !authz.ValidRole(u.role) || u.custom.Valid {
			return nil, unavailable(obs.CauseUserInactive)
		}
	}
	return pending, nil
}

func (service *Service) recordRoleUse(ctx context.Context, tx pgx.Tx, identity lockedOIDCIdentity, event uuid.UUID) error {
	entry, err := audit.NewOIDCRoleFirstUsed(identity.userID, identity.identityID, event)
	if err != nil {
		return unavailable(obs.CauseAuditEntryInvalid)
	}
	if err := service.auditor.Append(ctx, tx, entry); err != nil {
		return unavailable(obs.CauseAuditAppendFailed)
	}
	// Consume under the same user lock. Expiry of the first-use event cannot
	// make an assignment pending again, even if it is retained longer.
	tag, err := tx.Exec(ctx, `UPDATE access_assignments SET current_role_event_id=NULL WHERE user_id=$1 AND current_role_event_id=$2`, identity.userID, event)
	if err != nil || tag.RowsAffected() != 1 {
		return unavailable(obs.CauseAuditAppendFailed)
	}
	return nil
}
