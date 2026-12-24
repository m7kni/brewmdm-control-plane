-- name: LockAdmissionQuota :exec
SELECT pg_advisory_xact_lock(
    hashtextextended(sqlc.arg(lock_name)::text, 0)
);

-- name: LockGlobalAdmissionQuota :one
SELECT available_tokens, refilled_at, cooldown_until
FROM admission_global_quota_buckets
WHERE bucket_name = sqlc.arg(bucket_name)
FOR UPDATE;

-- name: CreateGlobalAdmissionQuota :exec
INSERT INTO admission_global_quota_buckets (
    bucket_name, available_tokens, refilled_at, cooldown_until
) VALUES (
    sqlc.arg(bucket_name), sqlc.arg(available_tokens), sqlc.arg(refilled_at), sqlc.arg(cooldown_until)
);

-- name: UpdateGlobalAdmissionQuota :exec
UPDATE admission_global_quota_buckets
SET available_tokens = sqlc.arg(available_tokens),
    refilled_at = sqlc.arg(refilled_at),
    cooldown_until = sqlc.arg(cooldown_until)
WHERE bucket_name = sqlc.arg(bucket_name);

-- name: LockResolvedIdentityAdmissionQuota :one
SELECT available_tokens, refilled_at, cooldown_until
FROM admission_resolved_identity_quota_buckets
WHERE bucket_name = sqlc.arg(bucket_name)
  AND identity_class = sqlc.arg(identity_class)
  AND identity_id = sqlc.arg(identity_id)
FOR UPDATE;

-- name: CreateResolvedIdentityAdmissionQuota :exec
INSERT INTO admission_resolved_identity_quota_buckets (
    bucket_name, identity_class, identity_id, available_tokens, refilled_at, cooldown_until
) VALUES (
    sqlc.arg(bucket_name), sqlc.arg(identity_class), sqlc.arg(identity_id),
    sqlc.arg(available_tokens), sqlc.arg(refilled_at), sqlc.arg(cooldown_until)
);

-- name: UpdateResolvedIdentityAdmissionQuota :exec
UPDATE admission_resolved_identity_quota_buckets
SET available_tokens = sqlc.arg(available_tokens),
    refilled_at = sqlc.arg(refilled_at),
    cooldown_until = sqlc.arg(cooldown_until)
WHERE bucket_name = sqlc.arg(bucket_name)
  AND identity_class = sqlc.arg(identity_class)
  AND identity_id = sqlc.arg(identity_id);

-- name: DeleteResolvedIdentityAdmissionQuota :execrows
DELETE FROM admission_resolved_identity_quota_buckets
WHERE bucket_name = sqlc.arg(bucket_name)
  AND identity_class = sqlc.arg(identity_class)
  AND identity_id = sqlc.arg(identity_id);

-- name: ListResolvedIdentityAdmissionQuotaCandidatesFromStart :many
SELECT bucket_name, identity_class, identity_id
FROM admission_resolved_identity_quota_buckets
ORDER BY bucket_name, identity_class, identity_id
LIMIT sqlc.arg(scan_size);

-- name: ListResolvedIdentityAdmissionQuotaCandidatesAfter :many
SELECT bucket_name, identity_class, identity_id
FROM admission_resolved_identity_quota_buckets
WHERE (bucket_name, identity_class, identity_id) > (
    sqlc.arg(after_bucket_name),
    sqlc.arg(after_identity_class),
    sqlc.arg(after_identity_id)
)
ORDER BY bucket_name, identity_class, identity_id
LIMIT sqlc.arg(scan_size);

-- name: GetQuotaMaintenanceCursor :one
SELECT bucket_name, identity_class, identity_id
FROM quota_maintenance_cursors
WHERE maintenance_class = sqlc.arg(maintenance_class);

-- name: SetQuotaMaintenanceCursor :exec
INSERT INTO quota_maintenance_cursors (
    maintenance_class, bucket_name, identity_class, identity_id
) VALUES (
    sqlc.arg(maintenance_class), sqlc.narg(bucket_name),
    sqlc.narg(identity_class), sqlc.narg(identity_id)
)
ON CONFLICT (maintenance_class) DO UPDATE
SET bucket_name = EXCLUDED.bucket_name,
    identity_class = EXCLUDED.identity_class,
    identity_id = EXCLUDED.identity_id;

-- name: GetQuotaMaintenanceReceipt :one
SELECT run_id, maintenance_class, affected_count, completed_at
FROM quota_maintenance_receipts
WHERE run_id = sqlc.arg(run_id);

-- name: InsertQuotaMaintenanceReceipt :one
INSERT INTO quota_maintenance_receipts (
    run_id, maintenance_class, affected_count, completed_at
) VALUES (
    sqlc.arg(run_id), sqlc.arg(maintenance_class),
    sqlc.arg(affected_count), sqlc.arg(completed_at)
)
RETURNING run_id, maintenance_class, affected_count, completed_at;

-- name: LockActiveEmailIdentity :one
SELECT true
FROM user_email_identities
WHERE id = sqlc.arg(email_identity_id)
  AND user_id = sqlc.arg(user_id)
  AND state = 'active'
FOR UPDATE;
