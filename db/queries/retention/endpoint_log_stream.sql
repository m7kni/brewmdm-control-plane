-- name: DeleteExpiredEndpointLogAuditEvents :one
WITH candidates AS MATERIALIZED (
    SELECT event.id
    FROM endpoint_log_stream_audit_events AS event
    WHERE event.occurred_at < sqlc.arg(cutoff_at)
    ORDER BY event.occurred_at, event.id
    LIMIT sqlc.arg(batch_size)
), deleted AS (
    DELETE FROM endpoint_log_stream_audit_events AS event
    USING candidates
    WHERE event.id = candidates.id
    RETURNING 1
)
SELECT count(*)::bigint AS affected_count FROM deleted;
