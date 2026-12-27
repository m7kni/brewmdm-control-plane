package auth

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// SelectedGrant identifies a single admitted action, never a browser session
// or an agent grant. Its limits come from storage, not the request.
type SelectedGrant struct {
	TokenID, UseID uuid.UUID
	Action         string
}

// TokenUseID links work to its checked use for delivery. It grants no rights.
func (session Session) TokenUseID() uuid.NullUUID {
	if grant := session.SelectedGrant; grant != nil {
		return uuid.NullUUID{UUID: grant.UseID, Valid: grant.UseID != uuid.Nil}
	}
	return session.AgentUseID()
}

// ResolveSelectedActor is for services implementing a named selected action.
// Supply the service's action, not the action from the grant. Use Decide for
// targets or QualifyForList and actor.TokenGroups for filtered SQL. A non-nil
// empty group list covers nothing. Writes also lock the issuer and credential.
func ResolveSelectedActor(ctx context.Context, tx pgx.Tx, session Session, action string) (Actor, error) {
	grant := session.SelectedGrant
	if tx == nil || grant == nil || grant.Action != action || grant.TokenID == uuid.Nil || grant.UseID == uuid.Nil ||
		session.ID != "" || session.Scope != "" || session.AgentGrant != nil || session.ReadGrant != nil {
		return Actor{}, ErrSessionUnavailable
	}
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return Actor{}, ErrSessionUnavailable
	}
	lock, mode := "", LockNone
	if action == "scripts:run" || action == "packages:install" {
		lock, mode = " FOR SHARE OF t", LockShare
	}
	var terms selectedTerms
	if err := terms.load(ctx, tx, user, *grant, lock); err != nil {
		return Actor{}, err
	}
	principal, err := ResolveActiveUserPrincipal(ctx, tx, user, mode)
	if err != nil {
		return Actor{}, err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return Actor{}, err
	}
	if !terms.expiry.After(now) {
		return Actor{}, ErrSessionUnavailable
	}
	return terms.actor(principal, *grant)
}

type selectedTerms struct {
	expiry  time.Time
	limited bool
	actions []string
	groups  []uuid.UUID
}

// Non-agent use events have no actor_user_id or request_operation. Match the
// issuer through the credential and the exact action through the use event.
func (t *selectedTerms) load(ctx context.Context, tx pgx.Tx, user uuid.UUID, grant SelectedGrant, lock string) error {
	err := tx.QueryRow(ctx, `SELECT t.expires_at, l.limited,
 ARRAY(SELECT action FROM access_token_actions WHERE token_id=t.id ORDER BY action),
 ARRAY(SELECT group_id FROM access_token_groups WHERE token_id=t.id ORDER BY group_id)
FROM api_tokens t JOIN access_token_limits l ON l.token_id=t.id
JOIN api_token_audit_events e ON e.actor_token_id=t.id AND e.subject_token_id=t.id
WHERE t.id=$1 AND t.created_by_user_id=$2 AND t.revoked_at IS NULL
 AND e.id=$3 AND e.operation='use' AND e.actor_kind='api-token' AND e.actor_user_id IS NULL
 AND e.scopes=ARRAY[$4]::text[] AND NOT EXISTS (SELECT FROM api_token_scopes WHERE token_id=t.id)`+lock,
		grant.TokenID, user, grant.UseID, grant.Action).Scan(&t.expiry, &t.limited, &t.actions, &t.groups)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	return err
}

func (t selectedTerms) actor(principal Principal, grant SelectedGrant) (Actor, error) {
	if !slices.Contains(t.actions, grant.Action) || (!t.limited && len(t.groups) != 0) || slices.Contains(t.groups, uuid.Nil) {
		return Actor{}, ErrSessionUnavailable
	}
	var required, projected []authz.Capability
	for _, action := range t.actions {
		rights := selectedRights(action, t.actions, t.limited)
		if len(rights) == 0 {
			return Actor{}, ErrSessionUnavailable
		}
		required = append(required, rights...)
		if action == grant.Action {
			projected = rights
		}
	}
	actor := Actor{Principal: Principal{UserID: principal.UserID}, TokenUse: uuid.NullUUID{UUID: grant.UseID, Valid: true}}
	if t.limited {
		actor.TokenGroups = append([]uuid.UUID{}, t.groups...)
	}
	for _, a := range principal.Assignments {
		if a.Limited || !authz.CanIssueAgentGrant(a.Role) || !a.Capabilities.HasAll(required...) {
			continue
		}
		// Retain the covering assignment, not its structural or management rights.
		actor.Principal.Assignments = append(actor.Principal.Assignments, Assignment{ID: a.ID, Capabilities: authz.CapabilitySetOf(projected...)})
	}
	if len(actor.Principal.Assignments) == 0 {
		return Actor{}, ErrSessionUnavailable
	}
	return actor, nil
}

func selectedRights(action string, actions []string, limited bool) []authz.Capability {
	switch action {
	case "fleet:read":
		return []authz.Capability{authz.FleetRead}
	case "policy:read":
		if !limited {
			return []authz.Capability{authz.PolicyRead}
		}
	case "vulnerabilities:read":
		return []authz.Capability{authz.VulnerabilitiesRead}
	case "scripts:read", "scripts:run":
		if slices.Contains(actions, "fleet:read") && (action == "scripts:read" || slices.Contains(actions, "scripts:read")) {
			return []authz.Capability{authz.FleetRead, authz.ScriptsRun}
		}
	case "packages:read", "packages:install":
		if !slices.Contains(actions, "fleet:read") {
			return nil
		}
		if action == "packages:read" {
			return []authz.Capability{authz.FleetRead}
		}
		if slices.Contains(actions, "packages:read") {
			return []authz.Capability{authz.FleetRead, authz.OperationsCreate}
		}
	}
	return nil
}
