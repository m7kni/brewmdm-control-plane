-- name: SeedRetentionRuntimePolicy :exec
INSERT INTO retention_runtime_policy (
    singleton, raw_evidence_retention_days, history_retention_days,
    maintenance_cadence_seconds, maintenance_batch_size, revision,
    updated_by_owner_user_id, updated_at
) VALUES (
    true, sqlc.arg(raw_evidence_retention_days), sqlc.arg(history_retention_days),
    sqlc.arg(maintenance_cadence_seconds), sqlc.arg(maintenance_batch_size),
    1, NULL, sqlc.arg(updated_at)
)
ON CONFLICT (singleton) DO NOTHING;

-- name: GetRetentionRuntimePolicy :one
SELECT raw_evidence_retention_days, history_retention_days,
       maintenance_cadence_seconds, maintenance_batch_size, revision
FROM retention_runtime_policy
WHERE singleton;

-- name: LockRetentionRuntimePolicy :one
SELECT raw_evidence_retention_days, history_retention_days,
       maintenance_cadence_seconds, maintenance_batch_size, revision
FROM retention_runtime_policy
WHERE singleton
FOR UPDATE;

-- name: GetRetentionPolicyOwnerReadAuthority :one
SELECT session.idle_expires_at, session.absolute_expires_at, assignment.role
FROM sessions AS session
JOIN users AS user_record ON user_record.id = session.user_id
LEFT JOIN access_assignments assignment ON assignment.user_id = user_record.id
WHERE session.id = sqlc.arg(session_id)
  AND session.user_id = sqlc.arg(user_id)
  AND session.scope = 'general'
  AND session.revoked_at IS NULL
  AND user_record.state = 'active' AND user_record.removed_at IS NULL
  AND assignment.role IS NOT NULL;

-- name: GetRetentionRuntimePolicyReceipt :one
SELECT idempotency_digest, request_fingerprint, actor_owner_user_id,
       raw_evidence_retention_days, history_retention_days,
       maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at
FROM retention_runtime_policy_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest);

-- name: AdvanceRetentionRuntimePolicy :one
UPDATE retention_runtime_policy
SET raw_evidence_retention_days = sqlc.arg(raw_evidence_retention_days),
    history_retention_days = sqlc.arg(history_retention_days),
    maintenance_cadence_seconds = sqlc.arg(maintenance_cadence_seconds),
    maintenance_batch_size = sqlc.arg(maintenance_batch_size),
    revision = revision + 1,
    updated_by_owner_user_id = sqlc.arg(actor_owner_user_id),
    updated_at = sqlc.arg(updated_at)
WHERE singleton AND revision = sqlc.arg(expected_revision)
RETURNING raw_evidence_retention_days, history_retention_days,
          maintenance_cadence_seconds, maintenance_batch_size, revision;

-- name: InsertRetentionRuntimePolicyReceipt :exec
INSERT INTO retention_runtime_policy_receipts (
    idempotency_digest, request_fingerprint, actor_owner_user_id,
    raw_evidence_retention_days, history_retention_days,
    maintenance_cadence_seconds, maintenance_batch_size, revision, updated_at
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint),
    sqlc.arg(actor_owner_user_id), sqlc.arg(raw_evidence_retention_days),
    sqlc.arg(history_retention_days), sqlc.arg(maintenance_cadence_seconds),
    sqlc.arg(maintenance_batch_size), sqlc.arg(revision), sqlc.arg(updated_at)
);
