-- name: DeleteExpiredDeliveredAuditEvents :one
WITH candidates AS MATERIALIZED (
    SELECT event.id
    FROM audit_events AS event
    WHERE event.occurred_at < sqlc.arg(cutoff_at)
      AND NOT EXISTS (
        SELECT 1 FROM outbox_events AS outbox
        WHERE outbox.payload->>'auditEventId' = event.id::text
          AND outbox.delivered_at IS NULL AND outbox.dead_lettered_at IS NULL
      )
    ORDER BY event.occurred_at, event.id
    LIMIT sqlc.arg(batch_size)
), deleted_terminal_outbox AS (
    DELETE FROM outbox_events AS outbox
    USING candidates
    WHERE outbox.payload->>'auditEventId' = candidates.id::text
      AND (outbox.delivered_at IS NOT NULL OR outbox.dead_lettered_at IS NOT NULL)
), deleted AS (
    DELETE FROM audit_events AS event USING candidates WHERE event.id = candidates.id RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;
