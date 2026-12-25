// Package commandanalyticscontrol owns the atomic exact-Owner control mutation.
package commandanalyticscontrol

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrUnavailable = errors.New("command analytics control is unavailable")

type Service struct{ pool *pgxpool.Pool }

func NewService(pool *pgxpool.Pool) *Service { return &Service{pool: pool} }

func (s *Service) UserOriginEnabled(ctx context.Context, userID, sessionID string) (bool, error) {
	if s == nil || s.pool == nil || ctx == nil || userID == "" || sessionID == "" && !delegated(ctx) {
		return false, ErrUnavailable
	}
	var enabled bool
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireOwner(ctx, tx, userID, sessionID, ReadCapability, false); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT enabled FROM command_analytics_user_origin_control WHERE singleton`).Scan(&enabled)
	})
	if err != nil {
		return false, err
	}
	return enabled, nil
}

func (s *Service) SetUserOriginEnabled(ctx context.Context, enabled bool, userID, sessionID string) error {
	if s == nil || s.pool == nil || ctx == nil || userID == "" || sessionID == "" && !delegated(ctx) {
		return ErrUnavailable
	}
	return store.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := requireOwner(ctx, tx, userID, sessionID, "", true); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE command_analytics_user_origin_control SET enabled=$1 WHERE singleton`, enabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrUnavailable
		}
		if !enabled {
			if _, err := tx.Exec(ctx, `DELETE FROM command_analytics_user_origin_statuses; DELETE FROM command_analytics_user_origin_windows`); err != nil {
				return err
			}
		}
		auditCtx := ctx
		if actor, ok := auth.AdmittedAgent(ctx); ok {
			auditCtx = audit.WithAgentUse(ctx, actor.AgentGrant.UseID)
		}
		// The authority check above validated the Owner and, for a browser,
		// its session. A bearer writes no session UUID.
		owner, _ := canonicalid.Read(userID)
		session, _ := canonicalid.Read(sessionID)
		fact, err := audit.NewUserOriginControlUpdated(owner, session)
		if err != nil {
			return err
		}
		return audit.NewPostgresAppender().Append(auditCtx, tx, fact)
	})
}

// ReadCapability names an agent grant's authority to read the structural
// Owner control. The write remains an exact Owner operation.
const ReadCapability = authz.CommandsRead

func delegated(ctx context.Context) bool {
	_, ok := auth.AdmittedAgent(ctx)
	return ok
}

// requireOwner admits the Owner's browser session, or an admitted agent grant
// issued by that Owner (no session ID), rechecked in this transaction.
func requireOwner(ctx context.Context, tx pgx.Tx, userID, sessionID string, capability authz.Capability, mutation bool) error {
	if actor, ok := auth.AdmittedAgent(ctx); ok {
		if sessionID != "" || actor.UserID != userID || auth.RequireAgentOwnerGrant(ctx, tx, actor, capability, mutation) != nil {
			return auth.ErrOwnerSessionForbidden
		}
		return nil
	}
	return auth.RequireOwnerSession(ctx, tx, userID, sessionID)
}
