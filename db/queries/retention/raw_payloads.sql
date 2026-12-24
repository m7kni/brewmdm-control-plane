-- name: SelectNextExpiredRawInventoryEvidencePayload :one
SELECT payload.device_id, payload.evidence_digest
FROM homebrew_inventory_evidence_payloads AS payload
WHERE payload.created_at < sqlc.arg(cutoff_at)
  AND NOT EXISTS (
      SELECT 1 FROM homebrew_inventory_observations AS observation
      WHERE (observation.device_id, observation.evidence_digest) = (payload.device_id, payload.evidence_digest)
        AND observation.accepted_at >= sqlc.arg(cutoff_at)
  )
ORDER BY payload.created_at ASC, payload.device_id ASC, payload.evidence_digest ASC
LIMIT 1;

-- name: LockRawInventoryEvidenceRetentionClass :exec
SELECT pg_advisory_xact_lock(hashtextextended('raw-inventory-evidence', 0));

-- name: LockRetentionInventoryDevice :one
SELECT id FROM managed_endpoints
WHERE id = sqlc.arg(device_id)
FOR UPDATE;

-- name: LockRetentionInventoryHead :one
SELECT observation_id FROM device_homebrew_inventory_heads
WHERE device_id = sqlc.arg(device_id)
FOR UPDATE;

-- name: DeleteRecheckedExpiredRawInventoryEvidencePayload :one
WITH deleted AS (
    DELETE FROM homebrew_inventory_evidence_payloads AS payload
    WHERE (payload.device_id, payload.evidence_digest) = (sqlc.arg(device_id)::uuid, sqlc.arg(evidence_digest)::bytea)
      AND payload.created_at < sqlc.arg(cutoff_at)
      AND NOT EXISTS (
          SELECT 1 FROM homebrew_inventory_observations AS observation
          WHERE (observation.device_id, observation.evidence_digest) = (payload.device_id, payload.evidence_digest)
            AND observation.accepted_at >= sqlc.arg(cutoff_at)
      )
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;
