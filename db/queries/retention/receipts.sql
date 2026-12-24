-- name: LockRetentionRun :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(run_id)::text, 0));

-- name: LockRetentionClass :exec
SELECT pg_advisory_xact_lock(hashtextextended(sqlc.arg(retention_class)::text, 0));

-- name: RetentionDatabaseNow :one
SELECT clock_timestamp()::timestamptz AS now;

-- name: LockMaintenanceRetentionRun :one
SELECT domain, retention_policy_revision, retention_raw_evidence_days,
       retention_history_days, retention_cadence_seconds,
       retention_batch_size, retention_policy_fingerprint
FROM maintenance_domain_runs
WHERE run_id = sqlc.arg(run_id)
FOR UPDATE;

-- name: BindMaintenanceRetentionRun :one
UPDATE maintenance_domain_runs
SET retention_policy_revision = sqlc.arg(retention_policy_revision),
    retention_raw_evidence_days = sqlc.arg(retention_raw_evidence_days),
    retention_history_days = sqlc.arg(retention_history_days),
    retention_cadence_seconds = sqlc.arg(retention_cadence_seconds),
    retention_batch_size = sqlc.arg(retention_batch_size),
    retention_policy_fingerprint = sqlc.arg(retention_policy_fingerprint)
WHERE run_id = sqlc.arg(run_id)
  AND domain = 'retention'
  AND retention_policy_revision IS NULL
  AND retention_raw_evidence_days IS NULL
  AND retention_history_days IS NULL
  AND retention_cadence_seconds IS NULL
  AND retention_batch_size IS NULL
  AND retention_policy_fingerprint IS NULL
RETURNING retention_policy_revision, retention_raw_evidence_days,
          retention_history_days, retention_cadence_seconds,
          retention_batch_size, retention_policy_fingerprint;

-- name: GetMaintenanceRetentionRunPolicy :one
SELECT retention_policy_revision, retention_raw_evidence_days,
       retention_history_days, retention_cadence_seconds,
       retention_batch_size, retention_policy_fingerprint
FROM maintenance_domain_runs
WHERE run_id = sqlc.arg(run_id)
  AND domain = 'retention';

-- name: GetRetentionMaintenanceCursor :one
SELECT next_step
FROM retention_maintenance_cursors
WHERE retention_class = sqlc.arg(retention_class);

-- name: SetRetentionMaintenanceCursor :exec
INSERT INTO retention_maintenance_cursors (retention_class, next_step)
VALUES (sqlc.arg(retention_class), sqlc.arg(next_step))
ON CONFLICT (retention_class) DO UPDATE
SET next_step = EXCLUDED.next_step;

-- name: GetRetentionMaintenanceReceipt :one
SELECT run_id, retention_class, policy_authority_revision,
       policy_authority_fingerprint, cutoff_at, affected_count, completed_at
FROM retention_maintenance_receipts
WHERE run_id = sqlc.arg(run_id);

-- name: InsertRetentionMaintenanceReceipt :one
INSERT INTO retention_maintenance_receipts (
    run_id, retention_class, policy_authority_revision,
    policy_authority_fingerprint, cutoff_at, affected_count, completed_at
) VALUES (
    sqlc.arg(run_id), sqlc.arg(retention_class), sqlc.arg(policy_authority_revision),
    sqlc.arg(policy_authority_fingerprint), sqlc.arg(cutoff_at),
    sqlc.arg(affected_count), sqlc.arg(completed_at)
)
RETURNING run_id, retention_class, policy_authority_revision,
          policy_authority_fingerprint, cutoff_at, affected_count, completed_at;
