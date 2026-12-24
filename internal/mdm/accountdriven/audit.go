package accountdriven

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func appendCeremonyAudit(ctx context.Context, tx pgx.Tx, actor, id uuid.UUID, mode Mode, issued bool) error {
	entry := audit.AccountDrivenAuthenticated(actor, id, string(mode))
	if issued {
		entry = audit.AccountDrivenProfileIssued(actor, id, string(mode))
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}

func (h *Handler) refuse(ctx context.Context, stage, reason string) error {
	return h.refuseForActor(ctx, stage, reason, uuid.Nil)
}

func (h *Handler) refuseForActor(ctx context.Context, stage, reason string, actor uuid.UUID) error {
	return store.WithTx(ctx, h.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, audit.AccountDrivenRefused(actor, stage, reason))
	})
}
