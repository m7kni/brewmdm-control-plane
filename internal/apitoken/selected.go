package apitoken

import (
	"context"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// ActionScope limits selected actions to the fleet or a set of device groups.
// A deleted final group leaves an explicit empty array, never fleet access.
type ActionScope struct {
	Kind           string   `json:"kind"`
	DeviceGroupIDs []string `json:"deviceGroupIds,omitzero"`
}

// tokenTerms keeps authority from the two storage formats separate, even for
// a read whose name is identical in both formats.
type tokenTerms struct {
	scopes  []Scope
	actions []string
	scope   *ActionScope
}

func (t tokenTerms) evidence() []Scope {
	if t.scope == nil {
		return t.scopes
	}
	values := make([]Scope, len(t.actions))
	for i, a := range t.actions {
		values[i] = Scope(a)
	}
	return values
}

// selectedCapabilities returns the full clause for an administrative issuer.
// Supporting reads must be selected explicitly, never inferred from writes.
func selectedCapabilities(actions []string, scope *ActionScope) ([]authz.Capability, bool) {
	if len(actions) == 0 || len(actions) > 7 || scope == nil {
		return nil, false
	}
	switch scope.Kind {
	case "fleet":
		if scope.DeviceGroupIDs != nil {
			return nil, false
		}
	case "groups":
		if scope.DeviceGroupIDs == nil {
			return nil, false
		}
		seen := make(map[string]bool, len(scope.DeviceGroupIDs))
		for _, id := range scope.DeviceGroupIDs {
			if !canonicalid.Valid(id) || seen[id] {
				return nil, false
			}
			seen[id] = true
		}
	default:
		return nil, false
	}
	caps := []authz.Capability{authz.AccessMutate}
	for i, a := range actions {
		if slices.Contains(actions[:i], a) {
			return nil, false
		}
		switch a {
		case "policy:read":
			if scope.Kind != "fleet" {
				return nil, false
			}
			caps = append(caps, authz.PolicyRead)
		case "vulnerabilities:read":
			caps = append(caps, authz.VulnerabilitiesRead)
		case "fleet:read":
			caps = append(caps, authz.FleetRead)
		case "scripts:read", "scripts:run", "packages:read", "packages:install":
			if !slices.Contains(actions, "fleet:read") {
				return nil, false
			}
			switch a {
			case "scripts:read":
				caps = append(caps, authz.ScriptsRun)
			case "scripts:run":
				if !slices.Contains(actions, "scripts:read") {
					return nil, false
				}
			case "packages:install":
				if !slices.Contains(actions, "packages:read") {
					return nil, false
				}
				caps = append(caps, authz.OperationsCreate)
			}
		default:
			return nil, false
		}
	}
	return caps, true
}

func (t tokenTerms) eligible(ctx context.Context, tx pgx.Tx, principal auth.Principal) (bool, error) {
	caps, ok := selectedCapabilities(t.actions, t.scope)
	if !ok {
		return false, nil
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{Principal: principal}, auth.Operation{
		Key: "api-tokens.selected-issuer", AnyOf: []auth.Requirement{{Presets: authz.AdministrativePresets(), All: caps}},
	})
	return decision.Result == auth.Permit, err
}

func (t tokenTerms) requireIssuer(ctx context.Context, tx pgx.Tx, user uuid.UUID) error {
	principal, err := resolveMinterPrincipal(ctx, tx, user, auth.LockShare)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return tokenUseFailure(err)
	}
	eligible, err := t.eligible(ctx, tx, principal)
	if err != nil {
		return tokenUseFailure(err)
	}
	if !eligible {
		return ErrForbidden
	}
	return nil
}

func storedScope(limited *bool, ids []string) *ActionScope {
	if limited == nil {
		return nil
	}
	if !*limited {
		return &ActionScope{Kind: "fleet"}
	}
	return &ActionScope{Kind: "groups", DeviceGroupIDs: ids}
}

func readTerms(ctx context.Context, tx pgx.Tx, id uuid.UUID, lock bool) (tokenTerms, error) {
	if lock {
		var locked uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM api_tokens WHERE id=$1 FOR UPDATE`, id).Scan(&locked); err != nil {
			return tokenTerms{}, err
		}
	}
	var t tokenTerms
	var limited *bool
	var ids []string
	var hasGrant bool
	err := tx.QueryRow(ctx, `SELECT
  ARRAY(SELECT scope FROM api_token_scopes WHERE token_id=$1 ORDER BY scope),
  (SELECT limited FROM access_token_limits WHERE token_id=$1),
  ARRAY(SELECT action FROM access_token_actions WHERE token_id=$1 ORDER BY action),
  ARRAY(SELECT group_id::text FROM access_token_groups WHERE token_id=$1 ORDER BY group_id),
  EXISTS(SELECT FROM api_token_preauthorization_grants WHERE token_id=$1)`, id).Scan(&t.scopes, &limited, &t.actions, &ids, &hasGrant)
	if err != nil {
		return tokenTerms{}, err
	}
	if limited == nil {
		if len(t.scopes) == 0 {
			return tokenTerms{}, ErrForbidden
		}
		t.actions = nil
		return t, nil
	}
	t.scope = storedScope(limited, ids)
	if _, ok := selectedCapabilities(t.actions, t.scope); !ok || len(t.scopes) != 0 || hasGrant || (!*limited && len(ids) != 0) {
		return tokenTerms{}, ErrForbidden
	}
	t.scopes = nil
	return t, nil
}

func insertTerms(ctx context.Context, tx pgx.Tx, id uuid.UUID, input MintInput) (tokenTerms, error) {
	if input.Scope == nil {
		scopes := canonicalScopes(input.Scopes)
		for _, scope := range scopes {
			if _, err := tx.Exec(ctx, `INSERT INTO api_token_scopes (token_id,scope) VALUES ($1,$2)`, id, scope); err != nil {
				return tokenTerms{}, ErrUnavailable
			}
		}
		return tokenTerms{scopes: scopes}, nil
	}
	scope := *input.Scope
	scope.DeviceGroupIDs = slices.Clone(scope.DeviceGroupIDs)
	slices.Sort(scope.DeviceGroupIDs)
	actions := slices.Clone(input.Actions)
	slices.Sort(actions)
	if _, err := tx.Exec(ctx, `INSERT INTO access_token_limits(token_id,limited) VALUES ($1,$2)`, id, scope.Kind == "groups"); err != nil {
		return tokenTerms{}, ErrUnavailable
	}
	if _, err := tx.Exec(ctx, `INSERT INTO access_token_actions(token_id,action) SELECT $1,unnest($2::text[])`, id, actions); err != nil {
		return tokenTerms{}, ErrUnavailable
	}
	if len(scope.DeviceGroupIDs) > 0 {
		ids := make([]uuid.UUID, len(scope.DeviceGroupIDs))
		for i, group := range scope.DeviceGroupIDs {
			ids[i] = uuid.MustParse(group)
		}
		result, err := tx.Exec(ctx, `INSERT INTO access_token_groups(token_id,group_id)
   SELECT $1,id FROM device_groups WHERE id=ANY($2::uuid[]) ORDER BY id FOR KEY SHARE`, id, ids)
		if err != nil {
			return tokenTerms{}, ErrUnavailable
		}
		if result.RowsAffected() != int64(len(scope.DeviceGroupIDs)) {
			return tokenTerms{}, ErrNotFound
		}
	}
	return tokenTerms{actions: actions, scope: &scope}, nil
}
