-- name: LockDeviceAuthenticationChallengeForSession :one
SELECT id, device_id, key_id, challenge_digest, body_digest, reader_capabilities, issued_at, expires_at, status
FROM device_authentication_challenges
WHERE id = sqlc.arg(id)
  AND device_id = sqlc.arg(device_id)
  AND key_id = sqlc.arg(key_id)
  AND purpose = 'device-session'
FOR UPDATE;

-- name: MarkDeviceAuthenticationChallengeFailed :execrows
UPDATE device_authentication_challenges
SET status = 'failed', consumed_at = sqlc.arg(failed_at)
WHERE id = sqlc.arg(id) AND status = 'pending';
