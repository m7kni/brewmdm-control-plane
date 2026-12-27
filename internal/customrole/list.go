package customrole

import (
	"context"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/accesscontrol"
)

// DefinitionView identifies a live definition that can be selected for assignment.
type DefinitionView struct {
	Version
	Name         string             `json:"name"`
	InUse        bool               `json:"inUse"`
	Capabilities []authz.Capability `json:"capabilities"`
}

// Catalogue contains assignable definitions and the closed editor vocabulary.
type Catalogue struct {
	Items         []DefinitionView                        `json:"items"`
	Grantable     []authz.Capability                      `json:"grantable"`
	Prerequisites map[authz.Capability][]authz.Capability `json:"prerequisites"`
}

// List returns live definitions for an Owner or Admin on a routine OIDC
// session or through their full-access agent credential.
func (s *Service) List(ctx context.Context, session auth.Session) (Catalogue, error) {
	if s == nil || s.pool == nil || ctx == nil {
		return Catalogue{}, ErrUnavailable
	}
	actor, sessionID, agent, ok := actorIDs(ctx, session)
	if !ok {
		return Catalogue{}, ErrForbidden
	}
	result := Catalogue{
		Items:         []DefinitionView{},
		Grantable:     authz.Grantable().Values(),
		Prerequisites: authz.GrantablePrerequisites(),
	}
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if agent {
			if err := auth.RequireAgentGrant(ctx, tx, session, "", false); err != nil {
				return ErrForbidden
			}
		} else {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			principal, err := auth.ResolveSessionPrincipal(ctx, tx, actor, sessionID, now, auth.LockNone)
			if err != nil || !principal.HasPreset(authz.AdministrativePresets()) {
				return ErrForbidden
			}
		}
		// Mirror requireUnreferenced, including disabled holders and empty mappings.
		rows, err := tx.Query(ctx, `SELECT def.id, def.revision, def.name,
  EXISTS (SELECT FROM access_assignments WHERE custom_role_id=def.id)
    OR EXISTS (SELECT FROM scim_group_role_mappings WHERE custom_role_id=def.id),
  ARRAY(SELECT capability FROM custom_role_capabilities WHERE role_id=def.id)
FROM custom_roles AS def WHERE def.retired_at IS NULL ORDER BY def.name, def.id LIMIT $1`, int64(accesscontrol.AccessControlV1LiveCustomRolesMaximum)+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var definition DefinitionView
			var stored []string
			if err := rows.Scan(&definition.ID, &definition.Revision, &definition.Name, &definition.InUse, &stored); err != nil {
				return err
			}
			definition.Capabilities = authz.CustomRoleSet(stored).Values()
			result.Items = append(result.Items, definition)
		}
		if uint64(len(result.Items)) > accesscontrol.AccessControlV1LiveCustomRolesMaximum {
			return ErrUnavailable
		}
		return rows.Err()
	})
	if err != nil {
		return Catalogue{}, closed(err)
	}
	return result, nil
}
