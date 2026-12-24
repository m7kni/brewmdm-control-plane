package audit

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type agentUseKey struct{}

// WithAgentUse binds business audit events to the authenticated grant use.
func WithAgentUse(ctx context.Context, use uuid.UUID) context.Context {
	return context.WithValue(ctx, agentUseKey{}, use)
}

// LinkAgentEvent attributes an existing, directly written domain fact to the
// admitted credential use. It must run in the transaction that writes the fact.
func LinkAgentEvent(ctx context.Context, tx pgx.Tx, event uuid.UUID) error {
	use, ok := ctx.Value(agentUseKey{}).(uuid.UUID)
	if !ok {
		return nil
	}
	_, err := tx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES ($1,$2)`, event, use)
	return err
}
