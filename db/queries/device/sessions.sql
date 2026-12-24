-- name: FindActiveDeviceSession :one
SELECT id, device_id, key_id
FROM device_sessions
WHERE token_digest = sqlc.arg(token_digest)
  AND status = 'active';

-- name: LockActiveDeviceForSession :one
SELECT id
FROM managed_endpoints
WHERE id = sqlc.arg(device_id)
  AND status = 'active'
FOR UPDATE;

-- name: LockActiveDeviceForReport :one
-- NO KEY: a status change still waits, but a foreign key check on a command or
-- report row does not, so a report cannot deadlock a command poll.
SELECT id
FROM managed_endpoints
WHERE id = sqlc.arg(device_id)
  AND status = 'active'
FOR NO KEY UPDATE;

-- name: LockActiveDeviceKeyForSession :one
SELECT id
FROM device_keys
WHERE id = sqlc.arg(key_id)
  AND device_id = sqlc.arg(device_id)
  AND status = 'active'
FOR UPDATE;

-- name: LockActiveDeviceSession :one
SELECT id, device_id, key_id, reader_capabilities,
       last_seen_at, idle_expires_at, absolute_expires_at
FROM device_sessions
WHERE id = sqlc.arg(id)
  AND device_id = sqlc.arg(device_id)
  AND key_id = sqlc.arg(key_id)
  AND token_digest = sqlc.arg(token_digest)
  AND status = 'active'
FOR UPDATE;

-- name: TouchActiveDeviceSession :one
UPDATE device_sessions
SET last_seen_at = sqlc.arg(last_seen_at),
    idle_expires_at = sqlc.arg(idle_expires_at)
WHERE id = sqlc.arg(id) AND status = 'active'
RETURNING last_seen_at, idle_expires_at, absolute_expires_at;

-- name: CreateDeviceSessionFromAuthenticationChallenge :execrows
INSERT INTO device_sessions (
    id, device_id, key_id, authentication_challenge_id, token_digest, status,
    reader_capabilities, created_at, last_seen_at, idle_expires_at, absolute_expires_at
) SELECT
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(key_id), sqlc.arg(authentication_challenge_id),
    sqlc.arg(token_digest), 'active', challenge.reader_capabilities,
    sqlc.arg(created_at), sqlc.arg(created_at), sqlc.arg(idle_expires_at), sqlc.arg(absolute_expires_at)
FROM device_authentication_challenges AS challenge
WHERE challenge.id = sqlc.arg(authentication_challenge_id);
