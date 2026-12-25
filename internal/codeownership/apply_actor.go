package codeownership

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

// ApplyActor is the person an apply writes for. SessionID is set when they apply
// in the console. Otherwise TokenID is the credential they issued, and TokenUseID
// the admitted use that links each audit event to the apply.
type ApplyActor struct {
	UserID, SessionID, TokenID, TokenUseID uuid.UUID
}

// Valid requires a person with exactly one of a session and a credential use.
func (a ApplyActor) Valid() bool {
	if a.SessionID != uuid.Nil {
		return a.UserID != uuid.Nil && a.TokenID == uuid.Nil && a.TokenUseID == uuid.Nil
	}
	return a.UserID != uuid.Nil && a.TokenID != uuid.Nil && a.TokenUseID != uuid.Nil
}

// Attribute links the audit events written with the returned context to the
// credential use. A person's events name their session instead.
func (a ApplyActor) Attribute(ctx context.Context) context.Context {
	if a.TokenUseID == uuid.Nil {
		return ctx
	}
	return audit.WithAgentUse(ctx, a.TokenUseID)
}

// Require checks the permissions the console asks for before the same change.
// The apply scope does not by itself carry them. The console also keeps
// fleet-wide changes from a person limited to some device groups, who may hold a
// token from before that limit.
func (a ApplyActor) Require(ctx context.Context, tx pgx.Tx, capabilities ...authz.Capability) error {
	if !a.Valid() || tx == nil {
		return ErrForbidden
	}
	principal, err := auth.ResolveActiveUserPrincipal(ctx, tx, a.UserID, auth.LockShare)
	if errors.Is(err, auth.ErrSessionUnavailable) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	var tokenUse uuid.NullUUID
	if a.TokenUseID != uuid.Nil {
		tokenUse = uuid.NullUUID{UUID: a.TokenUseID, Valid: true}
	}
	decision, err := auth.Decide(ctx, tx, auth.Actor{
		Principal: principal,
		TokenUse:  tokenUse,
	}, auth.CapabilityOperation("codeownership.apply", capabilities...))
	if err != nil {
		return err
	}
	if decision.Result != auth.Permit {
		return ErrForbidden
	}
	return nil
}
