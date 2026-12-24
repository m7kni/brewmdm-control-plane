-- name: SupersedePendingDeviceAuthenticationChallenges :execrows
UPDATE device_authentication_challenges
SET status = 'replaced', consumed_at = sqlc.arg(now)
WHERE device_id = sqlc.arg(device_id)
  AND key_id = sqlc.arg(key_id)
  AND status = 'pending';

-- name: CreateDeviceAuthenticationChallenge :one
INSERT INTO device_authentication_challenges (
    id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(key_id), sqlc.arg(challenge_digest),
    sqlc.arg(body_digest), sqlc.arg(purpose), 'pending', sqlc.arg(issued_at), sqlc.arg(expires_at)
)
RETURNING id;

-- name: CreateDeviceSessionAuthenticationChallenge :one
INSERT INTO device_authentication_challenges (
    id, device_id, key_id, challenge_digest, body_digest, purpose, status,
    reader_capabilities, issued_at, expires_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(key_id), sqlc.arg(challenge_digest),
    sqlc.arg(body_digest), 'device-session', 'pending', sqlc.arg(reader_capabilities),
    sqlc.arg(issued_at), sqlc.arg(expires_at)
)
RETURNING id;
