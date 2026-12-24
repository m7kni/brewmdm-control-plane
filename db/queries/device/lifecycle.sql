-- name: FindRotationSession :one
SELECT id, device_id, key_id, status, idle_expires_at, absolute_expires_at
FROM device_sessions
WHERE token_digest = sqlc.arg(token_digest);

-- name: LockRotationTerminalCandidate :exec
SELECT pg_advisory_xact_lock(
    hashtextextended('brewmdm.device-key-rotation.terminal-replay.v1:' || encode(sqlc.arg(locator_digest)::bytea, 'hex'), 0)
);

-- name: GetRotationTerminalReplay :one
SELECT operation_kind, operation_id, idempotency_digest, request_fingerprint,
       receipt, state, committed_at, expires_at
FROM device_key_rotation_terminal_replays
WHERE locator_digest = sqlc.arg(locator_digest);

-- name: LockRotationOperation :one
SELECT * FROM device_key_rotation_operations
WHERE id = sqlc.arg(id)
FOR UPDATE;

-- name: LockRotationDevice :one
SELECT id, status, authority_version
FROM managed_endpoints
WHERE id = sqlc.arg(id)
FOR UPDATE;

-- name: LockRotationKeys :many
SELECT id, generation, public_key, key_fingerprint, status
FROM device_keys
WHERE device_id = sqlc.arg(device_id)
ORDER BY id
FOR UPDATE;

-- name: LockRotationChallenges :many
SELECT id, proof_kind, challenge, challenge_digest, status, issued_at, expires_at
FROM device_key_rotation_challenges
WHERE operation_id = sqlc.arg(operation_id)
ORDER BY id
FOR UPDATE;

-- name: LockRotationSessions :many
SELECT id, key_id, token_digest, status, idle_expires_at, absolute_expires_at
FROM device_sessions
WHERE device_id = sqlc.arg(device_id)
ORDER BY id
FOR UPDATE;

-- name: CreateRotationOperation :exec
INSERT INTO device_key_rotation_operations (
    id, device_id, current_key_id, new_key_id, initiating_session_id,
    proposed_public_key, proposed_key_fingerprint, initiation_body_digest,
    expected_authority_version, expected_generation, status, created_at, expires_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'pending', $11, $12);

-- name: ReplacePendingRotations :exec
WITH replaced_operations AS (
    UPDATE device_key_rotation_operations
    SET status = 'replaced', replaced_at = sqlc.arg(now)
    WHERE device_id = sqlc.arg(device_id) AND status = 'pending'
    RETURNING id
)
UPDATE device_key_rotation_challenges
SET status = 'replaced', replaced_at = sqlc.arg(now)
WHERE operation_id IN (SELECT id FROM replaced_operations)
  AND status = 'pending';

-- name: CreateRotationChallenge :exec
INSERT INTO device_key_rotation_challenges (
    id, operation_id, proof_kind, challenge, challenge_digest, status, issued_at, expires_at
) VALUES ($1, $2, $3, $4, $5, 'pending', $6, $7);

-- name: RevokeRotationCurrentAuthority :exec
UPDATE device_keys SET status = 'revoked', revoked_at = sqlc.arg(now)
WHERE device_id = sqlc.arg(device_id) AND status = 'active';

-- name: RevokeRotationSessions :exec
UPDATE device_sessions SET status = 'revoked', revoked_at = sqlc.arg(now)
WHERE device_id = sqlc.arg(device_id) AND status = 'active';

-- name: ReplaceRotationAuthenticationChallenges :exec
UPDATE device_authentication_challenges SET status = 'replaced', consumed_at = sqlc.arg(now)
WHERE device_id = sqlc.arg(device_id) AND status = 'pending';

-- name: ConsumeRotationChallenge :execrows
UPDATE device_key_rotation_challenges SET status = 'consumed', consumed_at = sqlc.arg(now)
WHERE operation_id = sqlc.arg(operation_id) AND proof_kind = sqlc.arg(proof_kind) AND status = 'pending';

-- name: CreateRotatedKey :exec
INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
VALUES (sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(generation), sqlc.arg(public_key), 'active', sqlc.arg(created_at));

-- name: BumpRotationAuthority :one
UPDATE managed_endpoints SET authority_version = authority_version + 1
WHERE id = sqlc.arg(id) AND status = 'active'
  AND authority_version = sqlc.arg(expected_authority_version)
RETURNING authority_version;

-- name: CreateRotationSession :exec
INSERT INTO device_sessions (
    id, device_id, key_id, lifecycle_operation_id, token_digest, status,
    created_at, last_seen_at, idle_expires_at, absolute_expires_at
) VALUES ($1, $2, $3, $4, $5, 'active', $6, $6, $7, $8);

-- name: CompleteRotationOperation :execrows
UPDATE device_key_rotation_operations
SET status = 'completed', completed_at = sqlc.arg(now), request_fingerprint = sqlc.arg(request_fingerprint),
    receipt = sqlc.arg(receipt), replacement_session_id = sqlc.arg(replacement_session_id)
WHERE id = sqlc.arg(id) AND status = 'pending';

-- name: CreateRotationTerminalReplay :exec
INSERT INTO device_key_rotation_terminal_replays (
    locator_digest, operation_kind, operation_id, idempotency_digest,
    request_fingerprint, receipt, state, committed_at, expires_at
) VALUES (
    sqlc.arg(locator_digest), 'key-rotation', sqlc.arg(operation_id), sqlc.arg(idempotency_digest),
    sqlc.arg(request_fingerprint), sqlc.arg(receipt), 'completed', sqlc.arg(committed_at), sqlc.arg(expires_at)
);
