package remediation

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

// AuditFailureHaltDispatcher preserves the existing audit delivery and turns
// a failed terminal result for an automatic action into the durable failure
// halt. The scheduler advisory lock serializes this transition with waves.
type AuditFailureHaltDispatcher struct {
	pool     *pgxpool.Pool
	delegate outbox.Dispatcher
}

func NewAuditFailureHaltDispatcher(pool *pgxpool.Pool, delegate outbox.Dispatcher) (*AuditFailureHaltDispatcher, error) {
	if pool == nil || delegate == nil {
		return nil, ErrInvalid
	}
	return &AuditFailureHaltDispatcher{pool: pool, delegate: delegate}, nil
}

func (dispatcher *AuditFailureHaltDispatcher) Dispatch(ctx context.Context, delivery outbox.Delivery) error {
	if dispatcher == nil || dispatcher.pool == nil || dispatcher.delegate == nil || ctx == nil || delivery.Topic != outbox.TopicAuditEventRecorded {
		return ErrInvalid
	}
	if err := dispatcher.delegate.Dispatch(ctx, delivery); err != nil {
		return err
	}
	auditID, err := canonicalid.Read(delivery.AuditEventID)
	if err != nil {
		return ErrInvalid
	}
	tx, err := dispatcher.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err = lockRemediationScheduler(ctx, tx); err != nil {
		return ErrUnavailable
	}
	var eventType, targetState, operationID string
	if err = tx.QueryRow(ctx, `SELECT event_type,COALESCE(data->>'targetState',''),COALESCE(data->>'operationId','') FROM audit_events WHERE id=$1`, auditID).Scan(&eventType, &targetState, &operationID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUnavailable
		}
		return ErrUnavailable
	}
	if eventType != "operation.target.terminal" || targetState != "failed" {
		return tx.Commit(ctx)
	}
	parsedOperationID, err := canonicalid.Read(operationID)
	if err != nil {
		return ErrUnavailable
	}
	var actorID uuid.UUID
	if err = tx.QueryRow(ctx, `SELECT operation.creator_user_id FROM remediation_automatic_actions action JOIN operations operation ON operation.id=action.operation_id WHERE action.operation_id=$1`, parsedOperationID).Scan(&actorID); errors.Is(err, pgx.ErrNoRows) {
		return tx.Commit(ctx)
	} else if err != nil || actorID == uuid.Nil {
		return ErrUnavailable
	}
	var inserted bool
	if err = tx.QueryRow(ctx, `WITH inserted AS (
		INSERT INTO remediation_configuration_audit(actor_user_id,ring,action,subject,enabled,wave_limit,occurred_at)
		VALUES($1,NULL,'automatic-failure-halt',$2,false,NULL,clock_timestamp())
		ON CONFLICT DO NOTHING RETURNING 1
	) SELECT EXISTS(SELECT 1 FROM inserted)`, actorID, auditID.String()).Scan(&inserted); err != nil {
		return ErrUnavailable
	}
	if inserted {
		if _, err = tx.Exec(ctx, `UPDATE remediation_global_settings SET failure_halted=true,changed_at=clock_timestamp() WHERE singleton`); err != nil {
			return ErrUnavailable
		}
	}
	if err = tx.Commit(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

var _ outbox.Dispatcher = (*AuditFailureHaltDispatcher)(nil)
