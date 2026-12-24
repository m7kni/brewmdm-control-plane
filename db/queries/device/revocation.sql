-- name: LockDeviceForOwnerRevocation :one
SELECT endpoint.id, endpoint.status, endpoint.authority_version, endpoint.revoked_at,
       identity_record.instance_id
FROM managed_endpoints AS endpoint
JOIN brewmdm_instance_identity AS identity_record ON identity_record.singleton
WHERE endpoint.id = sqlc.arg(device_id)
FOR UPDATE OF endpoint;

-- name: GetDeviceKeyForRevocationReplay :one
SELECT generation, status
FROM device_keys
WHERE id = sqlc.arg(key_id) AND device_id = sqlc.arg(device_id);

-- name: LockActiveDeviceKeysForRevocation :many
SELECT id, generation
FROM device_keys
WHERE device_id = sqlc.arg(device_id) AND status = 'active'
ORDER BY id
FOR UPDATE;

-- name: LockPendingDeviceChallengesForRevocation :many
SELECT id
FROM device_authentication_challenges
WHERE device_id = sqlc.arg(device_id) AND status = 'pending'
ORDER BY id
FOR UPDATE;

-- name: LockActiveDeviceSessionsForRevocation :many
SELECT id
FROM device_sessions
WHERE device_id = sqlc.arg(device_id) AND status = 'active'
ORDER BY id
FOR UPDATE;

-- name: RevokeLockedDeviceAuthority :one
WITH revoked_keys AS (
    UPDATE device_keys
    SET status = 'revoked', revoked_at = sqlc.arg(now)
    WHERE device_id = sqlc.arg(device_id) AND status = 'active'
), revoked_challenges AS (
    UPDATE device_authentication_challenges
    SET status = 'replaced', consumed_at = sqlc.arg(now)
    WHERE device_id = sqlc.arg(device_id) AND status = 'pending'
), revoked_sessions AS (
    UPDATE device_sessions
    SET status = 'revoked', revoked_at = sqlc.arg(now)
    WHERE device_id = sqlc.arg(device_id) AND status = 'active'
)
UPDATE managed_endpoints
SET status = 'revoked', revoked_at = sqlc.arg(now), authority_version = authority_version + 1
WHERE managed_endpoints.id = sqlc.arg(device_id) AND managed_endpoints.status = 'active'
RETURNING authority_version;
