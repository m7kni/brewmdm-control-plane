package accessread

import (
	"context"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// CustomRole is one live custom role as the Access console lists it.
// AssignableByMe is true only for a browser session that holds access.mutate
// and every capability the role grants, the ceiling Preassign applies. It is a
// hint for the picker: the assignment itself is checked again in its own
// transaction, and freshness is not part of it.
type CustomRole struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Revision       int64    `json:"revision"`
	Capabilities   []string `json:"capabilities"`
	AssignableByMe bool     `json:"assignableByMe"`
}

// CustomRoleList holds every live custom role. The set is bounded by the
// protocol's live custom role maximum, so it is not paged.
type CustomRoleList struct {
	Items []CustomRole `json:"items"`
}

// ListCustomRolesForConsole lists live custom roles by name with the
// assignable-by-me flag computed from the caller's own current authority.
func (service *Service) ListCustomRolesForConsole(ctx context.Context, session auth.Session) (CustomRoleList, error) {
	result := CustomRoleList{Items: []CustomRole{}}
	err := service.withAuthorized(ctx, session, func(tx pgx.Tx, userID uuid.UUID) error {
		var assigners []authz.CapabilitySet
		if session.AgentGrant == nil && session.ReadGrant == nil {
			sessionID, err := canonicalUUID(session.ID)
			if err != nil {
				return ErrForbidden
			}
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return err
			}
			principal, err := auth.ResolveSessionPrincipal(ctx, tx, userID, sessionID, now, auth.LockNone)
			if err != nil {
				return ErrForbidden
			}
			decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.OperationFor("accessread.custom-roles.assignable", authz.AccessMutate))
			if err != nil {
				return ErrUnavailable
			}
			if decision.Result == auth.Permit {
				for _, assignment := range principal.Assignments {
					if assignment.ID != uuid.Nil && slices.Contains(decision.Qualified, assignment.ID) && assignment.Capabilities.Has(authz.AccessMutate) {
						assigners = append(assigners, assignment.Capabilities)
					}
				}
			}
		}
		rows, err := tx.Query(ctx, `SELECT r.id, r.name, r.revision,
COALESCE(array_agg(c.capability ORDER BY c.capability) FILTER (WHERE c.capability IS NOT NULL), '{}')
FROM custom_roles r LEFT JOIN custom_role_capabilities c ON c.role_id = r.id
WHERE r.retired_at IS NULL GROUP BY r.id ORDER BY r.name_fold, r.id`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var role CustomRole
			if err := rows.Scan(&id, &role.Name, &role.Revision, &role.Capabilities); err != nil {
				return err
			}
			role.ID = id.String()
			role.AssignableByMe = slices.ContainsFunc(assigners, func(held authz.CapabilitySet) bool {
				return access.WithinCeiling(held, role.Capabilities)
			})
			result.Items = append(result.Items, role)
		}
		return rows.Err()
	})
	if err != nil {
		return CustomRoleList{}, classify(err)
	}
	return result, nil
}
