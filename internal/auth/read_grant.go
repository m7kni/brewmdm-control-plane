package auth

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

// ReadGrant identifies one admitted use of a read-scoped API token on one named
// read route. It is deliberately not an AgentGrant: it never satisfies
// RequireAgentGrant, so no mutation helper or agent-only path accepts it, and a
// Session carrying it has no browser session ID or scope.
type ReadGrant struct {
	TokenID    uuid.UUID
	UseID      uuid.UUID
	Scope      string
	Capability authz.Capability
}

// RequireReadGrant rechecks the exact admitted use in the caller's read
// snapshot: the token is unrevoked and unexpired, still carries the grant's
// scope, and its issuing user is still active and still holds the mapped
// capability. It does not require access.mutate, which governs minting only.
func RequireReadGrant(ctx context.Context, tx pgx.Tx, session Session, capability authz.Capability) error {
	grant := session.ReadGrant
	if tx == nil || grant == nil || session.SelectedGrant != nil || session.AgentGrant != nil || grant.TokenID == uuid.Nil || grant.UseID == uuid.Nil || session.ID != "" || session.Scope != "" {
		return ErrSessionUnavailable
	}
	// The same scope must be present in both the stored token and its use event below.
	mapped, ok := authz.CapabilityForReadScope(grant.Scope)
	if !ok || mapped != capability || mapped != grant.Capability {
		return ErrSessionUnavailable
	}
	user, err := canonicalid.Read(session.UserID)
	if err != nil {
		return ErrSessionUnavailable
	}
	var expiry time.Time
	err = tx.QueryRow(ctx, `SELECT t.expires_at FROM api_tokens t
JOIN api_token_scopes s ON s.token_id=t.id AND s.scope=$4
JOIN api_token_audit_events e ON e.id=$3 AND e.actor_token_id=t.id AND e.subject_token_id=t.id AND e.operation='use' AND e.scopes=ARRAY[$4]::text[]
WHERE t.id=$1 AND t.created_by_user_id=$2 AND t.revoked_at IS NULL
AND NOT EXISTS (SELECT FROM access_token_limits WHERE token_id=t.id)`, grant.TokenID, user, grant.UseID, grant.Scope).Scan(&expiry)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrSessionUnavailable
	}
	if err != nil {
		return err
	}
	principal, err := ResolveActiveUserPrincipal(ctx, tx, user, LockNone)
	if err != nil {
		return err
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if !expiry.After(now) {
		return ErrSessionUnavailable
	}
	decision, err := Decide(ctx, tx, Actor{Principal: principal}, OperationFor("api.read-grant", mapped))
	if err != nil {
		return err
	}
	if decision.Result != Permit {
		return ErrSessionUnavailable
	}
	return nil
}
