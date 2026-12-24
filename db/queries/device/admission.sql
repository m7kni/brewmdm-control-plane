-- name: LockDeviceAdmissionInstance :one
SELECT instance_id
FROM brewmdm_instance_identity
WHERE singleton;

-- name: LockDeviceAdmissionKey :exec
SELECT pg_advisory_xact_lock(
    hashtextextended('brewmdm.device-admission.v1:' || encode(sqlc.arg(key_digest)::bytea, 'hex'), 0)
);

-- name: GetDeviceAdmissionState :one
SELECT key_kind, failures, window_started_at, expires_at
FROM device_authority_admission
WHERE key_digest = sqlc.arg(key_digest);

-- name: LockActiveDeviceKeyForAuthentication :one
SELECT endpoint.id AS device_id, key_record.id AS key_id, key_record.public_key
FROM managed_endpoints AS endpoint
JOIN device_keys AS key_record
  ON key_record.device_id = endpoint.id
WHERE endpoint.id = sqlc.arg(device_id)
  AND key_record.id = sqlc.arg(key_id)
  AND endpoint.status = 'active'
  AND key_record.status = 'active'
FOR UPDATE OF endpoint, key_record;

-- name: RecordDeviceAdmissionFailure :one
INSERT INTO device_authority_admission (
    key_digest, key_kind, failures, window_started_at, expires_at
) VALUES (
    sqlc.arg(key_digest), sqlc.arg(key_kind), 1, sqlc.arg(now), sqlc.arg(expires_at)
)
ON CONFLICT (key_digest) DO UPDATE SET
    window_started_at = CASE
        WHEN device_authority_admission.expires_at <= sqlc.arg(now)
            THEN sqlc.arg(now)
        ELSE device_authority_admission.window_started_at
    END,
    expires_at = CASE
        WHEN device_authority_admission.expires_at <= sqlc.arg(now)
            THEN sqlc.arg(expires_at)
        ELSE device_authority_admission.expires_at
    END,
    failures = CASE
        WHEN device_authority_admission.expires_at <= sqlc.arg(now) THEN 1
        ELSE LEAST(sqlc.arg(max_failures)::integer, device_authority_admission.failures + 1)
    END
WHERE device_authority_admission.key_kind = EXCLUDED.key_kind
RETURNING failures;
