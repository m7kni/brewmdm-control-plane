package audit

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// AppendSet records exactly what Append records for each entry, in a fixed
// number of statements. It takes only the kinds of entry that one operation
// writes for many devices. They need nothing beyond the event, its agent use
// and its outbox record; Append does more for some others.
func (appender *PostgresAppender) AppendSet(ctx context.Context, tx pgx.Tx, entries []Entry) error {
	if appender == nil || tx == nil {
		return errors.New("audit transaction and entries are required")
	}
	if len(entries) == 0 {
		return nil
	}
	types, actors, subjects := make([]string, len(entries)), make([]pgtype.UUID, len(entries)), make([]pgtype.UUID, len(entries))
	times, data := make([]*time.Time, len(entries)), make([]string, len(entries))
	for i, entry := range entries {
		switch entry.(type) {
		case accessDeliveryDecisionEntry, mdmRemoteOperationEntry, mdmDeclarationAssignmentEntry, mdmProfileRemovalRequestedEntry, mdmProfileRoutingEntry, operationTargetTerminalEntry, postureDeviceNonCompliantEntry, postureRecoveryEntry:
		default:
			return errors.New("audit entry cannot be appended in a set")
		}
		record, err := postgresEvent(entry)
		if err != nil {
			return err
		}
		types[i], actors[i], subjects[i], data[i] = record.eventType, record.actor, record.subject, string(record.data)
		// Like Append, use the database clock for server-observed events
		// that carry no explicit occurrence time.
		if !record.occurredAt.IsZero() {
			at := record.occurredAt.UTC()
			times[i] = &at
		}
	}
	rows, err := tx.Query(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data)
 SELECT event.type,event.actor,event.subject,coalesce(event.occurred_at,clock_timestamp()),event.data::jsonb
 FROM unnest($1::text[],$2::uuid[],$3::uuid[],$4::timestamptz[],$5::text[]) AS event(type,actor,subject,occurred_at,data)
 RETURNING id,occurred_at`, types, actors, subjects, times, data)
	if err != nil {
		return err
	}
	ids, recorded := make([]uuid.UUID, 0, len(entries)), make([]time.Time, 0, len(entries))
	var id uuid.UUID
	var at time.Time
	if _, err := pgx.ForEachRow(rows, []any{&id, &at}, func() error {
		ids, recorded = append(ids, id), append(recorded, at)
		return nil
	}); err != nil {
		return err
	}
	if len(ids) != len(entries) {
		return errors.New("audit event ID is unavailable")
	}
	if use, ok := ctx.Value(agentUseKey{}).(uuid.UUID); ok {
		if _, err := tx.Exec(ctx, `INSERT INTO api_agent_domain_events(event_id,use_event_id) SELECT unnest($1::uuid[]),$2::uuid`, ids, use); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO outbox_events(topic,payload,created_at,available_at)
 SELECT 'audit.event-recorded',jsonb_build_object('auditEventId',event.id::text),event.occurred_at,event.occurred_at
 FROM unnest($1::uuid[],$2::timestamptz[]) AS event(id,occurred_at)`, ids, recorded)
	return err
}
