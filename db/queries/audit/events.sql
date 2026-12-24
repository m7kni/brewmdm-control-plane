-- name: AppendAuditEvent :one
INSERT INTO audit_events (event_type, actor_user_id, actor_device_id, subject_id, occurred_at, data)
VALUES (
    sqlc.arg(event_type), sqlc.narg(actor_user_id), sqlc.narg(actor_device_id), sqlc.narg(subject_id),
    sqlc.arg(occurred_at), sqlc.arg(data)
)
RETURNING id;
