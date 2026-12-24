-- name: RevokeDeviceAuthority :exec
WITH revoked_keys AS (
    UPDATE device_keys
    SET status = 'revoked', revoked_at = sqlc.arg(now)
    WHERE device_id = sqlc.arg(device_id) AND status = 'active'
), revoked_sessions AS (
    UPDATE device_sessions
    SET status = 'revoked', revoked_at = sqlc.arg(now)
    WHERE device_id = sqlc.arg(device_id) AND status = 'active'
)
UPDATE managed_endpoints AS device
SET status = 'revoked', revoked_at = sqlc.arg(now)
WHERE device.id = sqlc.arg(device_id) AND device.status = 'active';

-- name: StoreAuthorityReceipt :exec
INSERT INTO device_authority_receipts (
    idempotency_digest, operation, claim_id, device_id, key_id, session_id,
    device_authority_version, expected_policy_key_epoch,
    request_fingerprint, receipt, created_at
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(operation), sqlc.narg(claim_id), sqlc.arg(device_id),
    sqlc.arg(key_id), sqlc.narg(session_id), sqlc.narg(device_authority_version), sqlc.narg(expected_policy_key_epoch),
    sqlc.arg(request_fingerprint), sqlc.arg(receipt), sqlc.arg(created_at)
);

-- name: GetAuthorityReceipt :one
SELECT operation, claim_id, device_id, key_id, session_id,
       device_authority_version, expected_policy_key_epoch,
       request_fingerprint, receipt
FROM device_authority_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest);

-- name: CreateDeviceKey :exec
INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
VALUES (sqlc.arg(id), sqlc.arg(device_id), 1, sqlc.arg(public_key), 'active', sqlc.arg(created_at));

-- name: CreateDeviceSession :exec
INSERT INTO device_sessions (
    id, device_id, key_id, authentication_challenge_id, token_digest, status,
    created_at, last_seen_at, idle_expires_at, absolute_expires_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(key_id), sqlc.arg(authentication_challenge_id),
    sqlc.arg(token_digest), 'active',
    sqlc.arg(created_at), sqlc.arg(created_at), sqlc.arg(idle_expires_at), sqlc.arg(absolute_expires_at)
);
