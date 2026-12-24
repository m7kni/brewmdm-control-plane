package command

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// RequireOperationWriteAuthority establishes the actor's authority to write
// an operation resource inside the caller's transaction. An admitted agent
// grant is rechecked against the exact use, revocation, expiry and its
// issuer's current Owner role. A browser session keeps its fresh-session
// check unchanged. Errors are returned raw so each store keeps its own
// mapping of auth.ErrSessionUnavailable to ErrForbidden.
func RequireOperationWriteAuthority(ctx context.Context, tx pgx.Tx, agent *auth.Session, owner, session uuid.UUID, now time.Time, capability authz.Capability) error {
	if agent != nil {
		if agent.UserID != owner.String() {
			return auth.ErrSessionUnavailable
		}
		return auth.RequireAgentGrant(ctx, tx, *agent, capability, true)
	}
	return auth.RequireRoutineSessionCapability(ctx, tx, owner, session, now, capability)
}

// SessionOrAgentID parses a browser session ID, or accepts the absent ID of
// an admitted agent grant.
func SessionOrAgentID(agent *auth.Session, value string) (uuid.UUID, error) {
	if agent != nil {
		if value != "" {
			return uuid.Nil, ErrForbidden
		}
		return uuid.Nil, nil
	}
	return canonicalUUID(value)
}
