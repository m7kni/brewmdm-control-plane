-- name: InsertOperation :execrows
INSERT INTO operations (
    id, creator_kind, creator_user_id, command_kind, package_kind,
    package_identity, cask_upgrade_policy, target_snapshot_digest,
    target_snapshot_json, request_digest, request_json, protocol_version,
    created_at, expires_at
) SELECT
    sqlc.arg(id), 'console-user', sqlc.arg(creator_user_id),
    sqlc.arg(command_kind), sqlc.arg(package_kind), sqlc.arg(package_identity),
    sqlc.narg(cask_upgrade_policy), sqlc.arg(target_snapshot_digest),
    sqlc.arg(target_snapshot_json), sqlc.arg(request_digest),
    sqlc.arg(request_json), sqlc.arg(protocol_version), sqlc.arg(created_at),
    sqlc.arg(expires_at)
WHERE sqlc.arg(expires_at) > clock_timestamp();

-- name: InsertOperationSchedule :exec
INSERT INTO operation_schedules (
    id, creator_user_id, command_kind, package_kind, package_identity,
    cask_upgrade_policy, not_before, not_after, state, created_at
) VALUES (
    sqlc.arg(id), sqlc.arg(creator_user_id), sqlc.arg(command_kind),
    sqlc.arg(package_kind), sqlc.arg(package_identity),
    sqlc.narg(cask_upgrade_policy), sqlc.arg(not_before),
    sqlc.arg(not_after), 'pending', sqlc.arg(created_at)
);

-- name: GetOperationSchedule :one
SELECT id, creator_user_id, command_kind, package_kind, package_identity,
       cask_upgrade_policy, not_before, not_after, state, operation_id, campaign_id,
       terminal_reason, created_at, terminal_at
FROM operation_schedules
WHERE id = sqlc.arg(id);

-- name: LockNextDueOperationSchedule :one
SELECT id, creator_user_id, command_kind, package_kind, package_identity,
       cask_upgrade_policy, not_before, not_after
FROM operation_schedules
WHERE state = 'pending'
  AND (not_before <= sqlc.arg(now) OR not_after <= sqlc.arg(now))
  AND (sqlc.narg(after_time)::timestamptz IS NULL OR
       (not_before, id) > (sqlc.narg(after_time)::timestamptz, sqlc.narg(after_id)::uuid))
ORDER BY not_before, id
FOR UPDATE SKIP LOCKED
LIMIT 1;
