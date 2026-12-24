-- name: MaintenanceHealthRows :many
WITH database_time AS (
    SELECT clock_timestamp()::timestamptz AS database_now
), domains AS (
    SELECT 'external_device_metadata'::text AS maintenance_domain
    UNION ALL SELECT 'quota'::text
    UNION ALL SELECT 'retention'::text
    UNION ALL SELECT 'transient'::text
)
SELECT domains.maintenance_domain AS domain,
       database_time.database_now,
       cursor.next_due_at,
       cursor.overdue_at,
       cursor.run_id,
       cursor.lease_expires_at,
       latest.scheduled_at AS latest_scheduled_at,
       latest.completed_at AS latest_completed_at,
	   failure.scheduled_at AS failure_scheduled_at,
	   failure.completed_at AS failure_completed_at,
	   failure.last_failure_class,
	   failure.last_failed_at,
       completed.run_id AS completed_run_id,
       completed.scheduled_at AS receipt_scheduled_at,
       completed.completed_at AS receipt_completed_at,
       completed.retention_policy_revision,
       completed.retention_raw_evidence_days,
       completed.retention_history_days,
       completed.retention_cadence_seconds,
       completed.retention_batch_size,
       completed.retention_policy_fingerprint,
       completed.transient_batch_size
FROM domains CROSS JOIN database_time
LEFT JOIN maintenance_domain_cursors AS cursor ON cursor.domain = domains.maintenance_domain
LEFT JOIN LATERAL (
	SELECT scheduled_at, completed_at
    FROM maintenance_domain_runs
    WHERE maintenance_domain_runs.domain = domains.maintenance_domain
    ORDER BY maintenance_domain_runs.scheduled_at DESC
    LIMIT 1
) AS latest ON true
LEFT JOIN LATERAL (
	SELECT scheduled_at, completed_at, last_failure_class, last_failed_at
	FROM maintenance_domain_runs
	WHERE maintenance_domain_runs.domain = domains.maintenance_domain
	  AND maintenance_domain_runs.last_failure_class IS NOT NULL
	ORDER BY maintenance_domain_runs.last_failed_at DESC
	LIMIT 1
) AS failure ON true
LEFT JOIN LATERAL (
    SELECT run_id, scheduled_at, completed_at, retention_policy_revision,
           retention_raw_evidence_days, retention_history_days,
           retention_cadence_seconds, retention_batch_size,
           retention_policy_fingerprint, transient_batch_size
    FROM maintenance_domain_runs
    WHERE maintenance_domain_runs.domain = domains.maintenance_domain
      AND maintenance_domain_runs.completed_at IS NOT NULL
    ORDER BY maintenance_domain_runs.scheduled_at DESC
    LIMIT 1
) AS completed ON true
ORDER BY 1;

-- name: QuotaMaintenanceReceipt :one
SELECT affected_count, completed_at
FROM quota_maintenance_receipts
WHERE run_id = sqlc.arg(run_id);

-- name: RetentionMaintenanceReceipts :many
SELECT run_id, retention_class, policy_authority_revision, policy_authority_fingerprint,
       affected_count, completed_at
FROM retention_maintenance_receipts
WHERE run_id = ANY(sqlc.arg(run_ids)::uuid[])
ORDER BY retention_class;

-- name: ExternalDeviceMetadataMaintenanceReceipt :one
SELECT started_at, finished_at, outcome
FROM external_device_metadata_sync_runs
WHERE id = sqlc.arg(run_id);
