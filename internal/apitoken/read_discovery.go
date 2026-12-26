package apitoken

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
)

// LiveReadScopes describes only the effective named read scopes of a presented
// API token. It is a discovery snapshot, not a grant, and never records a use.
// A read still needs exact admission and the domain's current-authority check.
func (service *Service) LiveReadScopes(ctx context.Context, presentation string) ([]Scope, error) {
	if service == nil || service.pool == nil {
		return nil, ErrUnavailable
	}
	if !service.readScopes {
		return nil, ErrForbidden
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	scopes, err := service.liveReadScopes(ctx, admitted)
	service.settle(admitted, err, time.Now().UTC())
	return scopes, err
}

func (service *Service) liveReadScopes(ctx context.Context, admitted presentationAdmission) ([]Scope, error) {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var token, minter uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id, created_by_user_id FROM api_tokens WHERE token_digest=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp()`, admitted.digest[:]).Scan(&token, &minter); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrUnauthorized
		}
		return nil, tokenUseFailure(err)
	}
	principal, err := resolveMinterPrincipal(ctx, tx, minter, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, ErrForbidden
	}
	if err != nil {
		return nil, tokenUseFailure(err)
	}
	selected, err := tokenScopesForID(ctx, tx, token, false)
	if err != nil {
		return nil, tokenUseFailure(err)
	}
	if !hasReadScope(selected) {
		return nil, ErrForbidden
	}
	actor := auth.Actor{Principal: principal}
	live := make([]Scope, 0, len(selected))
	for _, scope := range selected {
		capability, ok := CapabilityForScope(scope)
		if !IsReadScope(scope) || !ok {
			continue
		}
		decision, err := auth.Decide(ctx, tx, actor, auth.OperationFor("api.read-discovery", capability))
		if err != nil {
			return nil, ErrUnavailable
		}
		if decision.Result == auth.Permit {
			live = append(live, scope)
		}
	}
	return live, nil
}

// AdmitExactRead is the masked-read-only form of AdmitRead. It never considers
// an Owner agent credential, which has a different, unmasked response contract.
func (service *Service) AdmitExactRead(ctx context.Context, presentation string, scope Scope) (Actor, error) {
	// An empty operation label disables the legacy agent alternative in
	// authorizeUseInTx. Named read bookkeeping does not store an operation label.
	return service.admitRead(ctx, presentation, scope, "")
}
