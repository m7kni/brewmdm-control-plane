package profiles

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// RequireAgentProfileAuthority is the one rule for an agent changing a profile
// on the direct and layered paths. Presence of a grant is not enough: the
// credential must be a live agent:operations token, bound to the use admitted
// for this request, whose issuer is still an active Owner holding
// operations.create. With that authority an agent matches the Owner raw upload.
func RequireAgentProfileAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	err := auth.RequireAgentGrant(ctx, tx, session, authz.OperationsCreate, true)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	return err
}

// requireProfileRemovalAuthority applies the upload rule to removal: an agent
// needs the shared agent authority and a browser a fresh operations.create session.
func requireProfileRemovalAuthority(ctx context.Context, tx pgx.Tx, session auth.Session) error {
	if session.AgentGrant != nil {
		return RequireAgentProfileAuthority(ctx, tx, session)
	}
	return requireCapability(ctx, tx, session, authz.OperationsCreate, true)
}
