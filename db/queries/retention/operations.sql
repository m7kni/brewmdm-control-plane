-- Operation evidence has deliberately separate retention classes, but its
-- foreign keys require this fixed order: output/result material, then attempt
-- material, then terminal targets and their operation parent.

-- name: DeleteExpiredOperationOutput :one
WITH candidates AS MATERIALIZED (
    SELECT attempt.id, attempt.operation_id, attempt.endpoint_id
    FROM operation_delivery_attempts AS attempt
    JOIN operation_targets AS target
      ON (target.operation_id, target.endpoint_id) = (attempt.operation_id, attempt.endpoint_id)
    WHERE attempt.terminal_at < sqlc.arg(cutoff_at)
      AND target.terminal_at < sqlc.arg(cutoff_at)
      AND target.state IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
      AND (
          EXISTS (
              SELECT 1 FROM operation_result_receipts AS receipt
              WHERE (receipt.operation_id, receipt.endpoint_id, receipt.delivery_attempt_id) =
                    (attempt.operation_id, attempt.endpoint_id, attempt.id)
          )
          OR EXISTS (
              SELECT 1 FROM operation_output_manifests AS manifest
              WHERE (manifest.operation_id, manifest.endpoint_id, manifest.delivery_attempt_id) =
                    (attempt.operation_id, attempt.endpoint_id, attempt.id)
          )
          OR EXISTS (
              SELECT 1 FROM operation_output_chunks AS chunk
              WHERE (chunk.operation_id, chunk.endpoint_id, chunk.delivery_attempt_id) =
                    (attempt.operation_id, attempt.endpoint_id, attempt.id)
          )
      )
    ORDER BY attempt.terminal_at, attempt.id
    LIMIT sqlc.arg(batch_size)
), deleted_results AS (
    DELETE FROM operation_result_receipts AS receipt
    USING candidates
    WHERE (receipt.operation_id, receipt.endpoint_id, receipt.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
), deleted_manifests AS (
    DELETE FROM operation_output_manifests AS manifest
    USING candidates
    WHERE (manifest.operation_id, manifest.endpoint_id, manifest.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
	  AND (SELECT count(*) FROM deleted_results) >= 0
    RETURNING 1
), deleted_chunks AS (
    DELETE FROM operation_output_chunks AS chunk
    USING candidates
    WHERE (chunk.operation_id, chunk.endpoint_id, chunk.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
)
SELECT (
    (SELECT count(*) FROM deleted_results) +
    (SELECT count(*) FROM deleted_manifests) +
    (SELECT count(*) FROM deleted_chunks)
)::bigint AS affected_count;

-- name: DeleteExpiredCommandOutput :one
WITH candidates AS MATERIALIZED (
    SELECT attempt.id, attempt.invocation_id, attempt.endpoint_id
    FROM command_delivery_attempts AS attempt
    JOIN command_targets AS target
      ON (target.invocation_id, target.endpoint_id) = (attempt.invocation_id, attempt.endpoint_id)
    LEFT JOIN command_results AS result
      ON (result.invocation_id, result.endpoint_id, result.delivery_attempt_id) =
         (attempt.invocation_id, attempt.endpoint_id, attempt.id)
    LEFT JOIN command_failure_receipts AS failure
      ON (failure.invocation_id, failure.endpoint_id, failure.delivery_attempt_id) =
         (attempt.invocation_id, attempt.endpoint_id, attempt.id)
    WHERE attempt.state = 'completed'
      AND target.state IN ('succeeded', 'failed')
      AND COALESCE(result.completed_at, failure.accepted_at, attempt.offered_at) < sqlc.arg(cutoff_at)
      AND (
          result.delivery_attempt_id IS NOT NULL
          OR failure.delivery_attempt_id IS NOT NULL
          OR EXISTS (
              SELECT 1 FROM command_output_chunks AS chunk
              WHERE (chunk.invocation_id, chunk.endpoint_id, chunk.delivery_attempt_id) =
                    (attempt.invocation_id, attempt.endpoint_id, attempt.id)
          )
      )
    ORDER BY COALESCE(result.completed_at, failure.accepted_at, attempt.offered_at), attempt.id
    LIMIT sqlc.arg(batch_size)
), deleted_results AS (
    DELETE FROM command_results AS result
    USING candidates
    WHERE (result.invocation_id, result.endpoint_id, result.delivery_attempt_id) =
          (candidates.invocation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
), deleted_failures AS (
    DELETE FROM command_failure_receipts AS failure
    USING candidates
    WHERE (failure.invocation_id, failure.endpoint_id, failure.delivery_attempt_id) =
          (candidates.invocation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
), deleted_chunks AS (
    DELETE FROM command_output_chunks AS chunk
    USING candidates
    WHERE (chunk.invocation_id, chunk.endpoint_id, chunk.delivery_attempt_id) =
          (candidates.invocation_id, candidates.endpoint_id, candidates.id)
      AND (SELECT count(*) FROM deleted_results) >= 0
      AND (SELECT count(*) FROM deleted_failures) >= 0
    RETURNING 1
)
SELECT (
    (SELECT count(*) FROM deleted_results) +
    (SELECT count(*) FROM deleted_failures) +
    (SELECT count(*) FROM deleted_chunks)
)::bigint AS affected_count;

-- name: DeleteExpiredOperationDeliveryAttempts :one
WITH candidates AS MATERIALIZED (
    SELECT attempt.id, attempt.operation_id, attempt.endpoint_id
    FROM operation_delivery_attempts AS attempt
    JOIN operation_targets AS target
      ON (target.operation_id, target.endpoint_id) = (attempt.operation_id, attempt.endpoint_id)
    WHERE attempt.terminal_at < sqlc.arg(cutoff_at)
      AND target.terminal_at < sqlc.arg(cutoff_at)
      AND target.state IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
      AND NOT EXISTS (
          SELECT 1 FROM operation_output_chunks AS chunk
          WHERE (chunk.operation_id, chunk.endpoint_id, chunk.delivery_attempt_id) =
                (attempt.operation_id, attempt.endpoint_id, attempt.id)
      )
      AND NOT EXISTS (
          SELECT 1 FROM operation_output_manifests AS manifest
          WHERE (manifest.operation_id, manifest.endpoint_id, manifest.delivery_attempt_id) =
                (attempt.operation_id, attempt.endpoint_id, attempt.id)
      )
      AND NOT EXISTS (
          SELECT 1 FROM operation_result_receipts AS receipt
          WHERE (receipt.operation_id, receipt.endpoint_id, receipt.delivery_attempt_id) =
                (attempt.operation_id, attempt.endpoint_id, attempt.id)
      )
    ORDER BY attempt.terminal_at, attempt.id
    LIMIT sqlc.arg(batch_size)
), cleared_targets AS (
    UPDATE operation_targets AS target
    SET current_delivery_attempt_id = NULL
    FROM candidates
    WHERE (target.operation_id, target.endpoint_id, target.current_delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
	RETURNING 1
), deleted_dead_letters AS (
    DELETE FROM operation_dead_letters AS dead_letter
    USING candidates
    WHERE (dead_letter.operation_id, dead_letter.endpoint_id, dead_letter.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
), deleted_failures AS (
    DELETE FROM operation_failure_receipts AS failure
    USING candidates
    WHERE (failure.operation_id, failure.endpoint_id, failure.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
), deleted_starts AS (
    DELETE FROM operation_starts AS start_record
    USING candidates
    WHERE (start_record.operation_id, start_record.endpoint_id, start_record.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
    RETURNING 1
), deleted_acknowledgements AS (
    DELETE FROM operation_acknowledgements AS acknowledgement
    USING candidates
    WHERE (acknowledgement.operation_id, acknowledgement.endpoint_id, acknowledgement.delivery_attempt_id) =
          (candidates.operation_id, candidates.endpoint_id, candidates.id)
	  AND (SELECT count(*) FROM deleted_starts) >= 0
    RETURNING 1
), deleted_attempts AS (
    DELETE FROM operation_delivery_attempts AS attempt
    USING candidates
    WHERE attempt.id = candidates.id
      AND (SELECT count(*) FROM cleared_targets) >= 0
      AND (SELECT count(*) FROM deleted_dead_letters) >= 0
      AND (SELECT count(*) FROM deleted_failures) >= 0
      AND (SELECT count(*) FROM deleted_acknowledgements) >= 0
    RETURNING 1
)
SELECT (
    (SELECT count(*) FROM deleted_dead_letters) +
    (SELECT count(*) FROM deleted_failures) +
    (SELECT count(*) FROM deleted_starts) +
    (SELECT count(*) FROM deleted_acknowledgements) +
    (SELECT count(*) FROM deleted_attempts)
)::bigint AS affected_count;

-- name: DeleteExpiredTerminalOperations :one
WITH candidates AS MATERIALIZED (
    SELECT operation.id
    FROM operations AS operation
    WHERE NOT EXISTS (
        SELECT 1
        FROM operation_targets AS target
        WHERE target.operation_id = operation.id
          AND (
              target.state NOT IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
              OR target.terminal_at >= sqlc.arg(cutoff_at)
          )
    )
      AND NOT EXISTS (
        SELECT 1 FROM operation_delivery_attempts AS attempt
        WHERE attempt.operation_id = operation.id
      )
      AND NOT EXISTS (
        SELECT 1 FROM operation_campaign_children AS child
        WHERE child.operation_id = operation.id
      )
    ORDER BY operation.created_at, operation.id
    LIMIT sqlc.arg(batch_size)
), deleted_cancellations AS (
    DELETE FROM operation_cancel_receipts AS receipt
    USING candidates
    WHERE receipt.operation_id = candidates.id
    RETURNING 1
), deleted_creations AS (
    DELETE FROM operation_create_receipts AS receipt
    USING candidates
    WHERE receipt.operation_id = candidates.id
    RETURNING 1
), deleted_targets AS (
    DELETE FROM operation_targets AS target
    USING candidates
    WHERE target.operation_id = candidates.id
	  AND (SELECT count(*) FROM deleted_cancellations) >= 0
	  AND (SELECT count(*) FROM deleted_creations) >= 0
    RETURNING 1
), deleted_operations AS (
    DELETE FROM operations AS operation
    USING candidates
    WHERE operation.id = candidates.id
      AND (SELECT count(*) FROM deleted_targets) >= 0
    RETURNING 1
)
SELECT (
    (SELECT count(*) FROM deleted_cancellations) +
    (SELECT count(*) FROM deleted_creations) +
    (SELECT count(*) FROM deleted_targets) +
    (SELECT count(*) FROM deleted_operations)
)::bigint AS affected_count;
