-- name: InsertPreauthorizedEnrollmentPrepareAuditEvent :exec
INSERT INTO preauthorized_enrollment_prepare_audit_events (
    id, authorization_id, authorization_use_id, event_type, occurred_at
) VALUES (
    sqlc.arg(id), sqlc.arg(authorization_id), sqlc.narg(authorization_use_id),
    sqlc.arg(event_type), sqlc.arg(occurred_at)
);
