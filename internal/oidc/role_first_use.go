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

// pendingRoleUse runs only after locking the current connection, identity and
// active user. The pointer is evidence, never a way to supply a missing role.
func pendingRoleUse(ctx context.Context, tx pgx.Tx, connection uuid.UUID, identity lockedOIDCIdentity) (uuid.UUID, error) {
	var event, actor, custom uuid.NullUUID
	var role authz.Role
	var source string
	var matches, managed bool
	err := tx.QueryRow(ctx, `SELECT x.current_role_event_id,x.role,x.custom_role_id,a.actor_user_id,COALESCE(a.data->>'source',''),
 (a.event_type='user.role-assigned' AND a.subject_id=u.id
 AND a.data->>'connectionId'=$2::uuid::text
 AND CASE WHEN $4 THEN a.data->>'pendingUserId'=u.id::text ELSE a.data->>'identityId'=$3::uuid::text END
 AND CASE WHEN x.custom_role_id IS NULL THEN a.data->>'preset'=x.role ELSE a.data->>'customRoleId'=x.custom_role_id::text END
 AND CASE WHEN a.data->>'source'='directory' THEN x.role_source='scim'
 ELSE x.role_source='local' AND a.data->>'source' IN ('explicit','edit') END) IS TRUE,
 EXISTS (SELECT 1 FROM scim_identities s WHERE s.user_id=u.id AND s.connection_id=$2)
 FROM users u JOIN access_assignments x ON x.user_id=u.id LEFT JOIN audit_events a ON a.id=x.current_role_event_id
 WHERE u.id=$1 AND u.state='active' AND u.removed_at IS NULL`, identity.userID, connection, identity.identityID, identity.boundEmail).Scan(&event, &role, &custom, &actor, &source, &matches, &managed)
	if err != nil {
		return uuid.Nil, unavailable(obs.CauseIdentityLookupFailed)
	}
	if !event.Valid {
		return uuid.Nil, nil
	}
	if !matches || managed && source != "directory" && !authz.IsStructuralOwner(role) {
		return uuid.Nil, unavailable(obs.CauseUserInactive)
	}
	if source == "directory" {
		current, err := scim.MatchesCurrentMapping(ctx, tx, connection, identity.identityID, identity.userID, role)
		if err != nil || !current {
			return uuid.Nil, unavailable(obs.CauseUserInactive)
		}
	}
	if role == authz.Custom {
		if !custom.Valid {
			return uuid.Nil, unavailable(obs.CauseUserInactive)
		}
		if source == "explicit" {
			if err := access.RecheckCustomPreassignment(ctx, tx, actor.UUID, custom.UUID); err != nil {
				return uuid.Nil, unavailable(obs.CauseUserInactive)
			}
		} else {
			var live uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT id FROM custom_roles WHERE id=$1 AND retired_at IS NULL FOR SHARE`, custom.UUID).Scan(&live); err != nil {
				return uuid.Nil, unavailable(obs.CauseUserInactive)
			}
		}
	} else if !authz.ValidRole(role) || custom.Valid {
		return uuid.Nil, unavailable(obs.CauseUserInactive)
	}
	return event.UUID, nil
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
