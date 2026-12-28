package audit

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/store/auditdb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/outboxdb"
)

// OperationCampaignRemainingStopped records that an authorised operator or
// agent credential stopped remaining batches on an operation campaign while
// allowing devices already running to finish (#337).
const OperationCampaignRemainingStopped FoundationEventName = "operation.campaign.remaining-stopped"

// AppendOperationCampaignRemainingStopped persists an
// operation.campaign.remaining-stopped audit event, its agent domain linkage
// when called under an agent credential, and its outbox record inside tx.
func (appender *PostgresAppender) AppendOperationCampaignRemainingStopped(
	ctx context.Context,
	tx pgx.Tx,
	ownerID, campaignID uuid.UUID,
	occurredAt time.Time,
) error {
	if appender == nil || ctx == nil || tx == nil ||
		ownerID == uuid.Nil || campaignID == uuid.Nil || !validAuditOccurredAt(occurredAt) {
		return errors.New("operation campaign stop-remaining audit entry is invalid")
	}
	now := occurredAt.UTC()
	eventID, err := auditdb.New(tx).AppendAuditEvent(ctx, auditdb.AppendAuditEventParams{
		EventType:   string(OperationCampaignRemainingStopped),
		ActorUserID: pgtype.UUID{Bytes: ownerID, Valid: true},
		SubjectID:   pgtype.UUID{Bytes: campaignID, Valid: true},
		OccurredAt:  pgtype.Timestamptz{Time: now, Valid: true},
		Data:        []byte(`{}`),
	})
	if err != nil || !eventID.Valid {
		if err == nil {
			err = errors.New("audit event ID is unavailable")
		}
		return err
	}
	if use, ok := ctx.Value(agentUseKey{}).(uuid.UUID); ok {
		if _, err := tx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) VALUES ($1,$2)`, eventID, use); err != nil {
			return err
		}
	}
	payload := []byte(fmt.Sprintf(`{"auditEventId":"%s"}`, uuid.UUID(eventID.Bytes).String()))
	outboxQueries := outboxdb.New(tx)
	outboxID, err := outboxQueries.EnqueueOutboxEvent(ctx, outboxdb.EnqueueOutboxEventParams{
		Topic:       "audit.event-recorded",
		Payload:     payload,
		CreatedAt:   pgtype.Timestamptz{Time: now, Valid: true},
		AvailableAt: pgtype.Timestamptz{Time: now, Valid: true},
	})
	if err != nil {
		return err
	}
	if UrgentEvent(string(OperationCampaignRemainingStopped)) {
		if err := outboxQueries.MarkOutboxEventUrgent(ctx, outboxID); err != nil {
			return err
		}
	}
	return nil
}
