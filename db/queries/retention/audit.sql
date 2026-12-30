-- name: DeleteExpiredDeliveredAuditEvents :one
SELECT public.prune_delivered_audit_events(
    sqlc.arg(cutoff_at)::timestamptz,
    sqlc.arg(batch_size)::integer
)::bigint AS deleted_count;
