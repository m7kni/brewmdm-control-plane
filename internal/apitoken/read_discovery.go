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
	scopes, _, err := service.LiveReadAccess(ctx, presentation)
	return scopes, err
}

// LiveReadAccess also reports whether discovery must filter out tools whose
// GET pattern is not listed by SelectedAction, even if its scope name matches.
func (service *Service) LiveReadAccess(ctx context.Context, presentation string) ([]Scope, bool, error) {
	if service == nil || service.pool == nil {
		return nil, false, ErrUnavailable
	}
	if !service.readScopes {
		return nil, false, ErrForbidden
	}
	admitted, err := service.admit(ctx, presentation, time.Now().UTC())
	if err != nil {
		return nil, false, err
	}
	scopes, bounded, err := service.liveReadScopes(ctx, admitted)
	service.settle(admitted, err, time.Now().UTC())
	return scopes, bounded, err
}

func (service *Service) liveReadScopes(ctx context.Context, admitted presentationAdmission) ([]Scope, bool, error) {
	tx, err := service.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, false, ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var token, minter uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id, created_by_user_id FROM api_tokens WHERE token_digest=$1 AND revoked_at IS NULL AND expires_at > clock_timestamp()`, admitted.digest[:]).Scan(&token, &minter); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, ErrUnauthorized
		}
		return nil, false, tokenUseFailure(err)
	}
	principal, err := resolveMinterPrincipal(ctx, tx, minter, auth.LockNone)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return nil, false, ErrForbidden
	}
	if err != nil {
		return nil, false, tokenUseFailure(err)
	}
	terms, err := readTerms(ctx, tx, token, false)
	if errors.Is(err, ErrForbidden) {
		return nil, false, ErrForbidden
	}
	if err != nil {
		return nil, false, tokenUseFailure(err)
	}
	selected := terms.scopes
	if terms.scope != nil {
		eligible, err := terms.eligible(ctx, tx, principal)
		if err != nil {
			return nil, false, tokenUseFailure(err)
		}
		if !eligible {
			return nil, false, ErrForbidden
		}
		for _, action := range terms.actions {
			if IsReadScope(Scope(action)) {
				selected = append(selected, Scope(action))
			}
		}
	}
	if !hasReadScope(selected) {
		return nil, false, ErrForbidden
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
			return nil, false, ErrUnavailable
		}
		if decision.Result == auth.Permit {
			live = append(live, scope)
		}
	}
	return live, terms.scope != nil, nil
}

// AdmitExactRead is the masked-read-only form of AdmitRead. It never considers
// a full agent credential, which has a different, unmasked response contract.
func (service *Service) AdmitExactRead(ctx context.Context, presentation string, scope Scope) (Actor, error) {
	// An empty operation label disables the legacy agent alternative in
	// authorizeUseInTx. Named read bookkeeping does not store an operation label.
	return service.admitRead(ctx, presentation, scope, "")
}
