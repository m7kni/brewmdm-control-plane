-- Owner read projections. Command mutations deliberately remain in the
-- transaction-owning domain package because their lock order is part of the
-- authority contract rather than a collection of independent statements.

-- name: GetOperation :one
SELECT id, creator_user_id, creator_kind, creator_device_id, requester_local_uid, requester_audit_session_id,
       command_kind, package_kind, package_identity,
       target_snapshot_digest, target_snapshot_json, request_digest,
       request_json, protocol_version, created_at, expires_at
FROM operations
WHERE id = sqlc.arg(operation_id);

-- name: GetOperationCursor :one
SELECT created_at
FROM operations
WHERE id = sqlc.arg(operation_id);

-- name: GetOperationGroupProvenance :one
SELECT group_id, revision, name_snapshot, membership_digest, membership_count
FROM operation_device_group_provenance
WHERE operation_id = sqlc.arg(operation_id);

-- name: GetOperationCampaignChild :one
SELECT campaign_id, stage_number, batch_number
FROM operation_campaign_children
WHERE operation_id = sqlc.arg(operation_id);

-- name: ListOperations :many
SELECT operation.id, operation.creator_user_id, operation.creator_kind, operation.creator_device_id, operation.requester_local_uid, operation.requester_audit_session_id,
       operation.command_kind, operation.package_kind, operation.package_identity,
       target_snapshot_digest, created_at, expires_at
FROM operations AS operation
WHERE (sqlc.narg(filter_endpoint_id)::uuid IS NULL OR EXISTS (
    SELECT 1 FROM operation_targets AS target
    WHERE target.operation_id = operation.id AND target.endpoint_id = sqlc.narg(filter_endpoint_id)::uuid
))
  AND (sqlc.narg(filter_from)::timestamptz IS NULL OR operation.created_at >= sqlc.narg(filter_from)::timestamptz)
  AND (sqlc.narg(filter_to)::timestamptz IS NULL OR operation.created_at < sqlc.narg(filter_to)::timestamptz)
  AND (sqlc.narg(filter_package_search)::text IS NULL OR operation.package_identity = sqlc.narg(filter_package_search)::text OR operation.package_identity ILIKE '%' || sqlc.narg(filter_package_search)::text || '%' ESCAPE '\')
  AND (sqlc.narg(filter_state)::text IS NULL OR sqlc.narg(filter_state)::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state <> 'cancelled') THEN 'cancelled'
      ELSE 'terminal'
  END)
ORDER BY operation.created_at DESC, operation.id DESC
LIMIT sqlc.arg(result_limit);

-- name: ListOperationsBefore :many
SELECT operation.id, operation.creator_user_id, operation.creator_kind, operation.creator_device_id, operation.requester_local_uid, operation.requester_audit_session_id,
       operation.command_kind, operation.package_kind, operation.package_identity,
       target_snapshot_digest, created_at, expires_at
FROM operations AS operation
WHERE (operation.created_at, operation.id) < (sqlc.arg(before_created_at), sqlc.arg(before_operation_id)::uuid)
  AND (sqlc.narg(filter_endpoint_id)::uuid IS NULL OR EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND target.endpoint_id = sqlc.narg(filter_endpoint_id)::uuid
  ))
  AND (sqlc.narg(filter_from)::timestamptz IS NULL OR operation.created_at >= sqlc.narg(filter_from)::timestamptz)
  AND (sqlc.narg(filter_to)::timestamptz IS NULL OR operation.created_at < sqlc.narg(filter_to)::timestamptz)
  AND (sqlc.narg(filter_package_search)::text IS NULL OR operation.package_identity = sqlc.narg(filter_package_search)::text OR operation.package_identity ILIKE '%' || sqlc.narg(filter_package_search)::text || '%' ESCAPE '\')
  AND (sqlc.narg(filter_state)::text IS NULL OR sqlc.narg(filter_state)::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state <> 'cancelled') THEN 'cancelled'
      ELSE 'terminal'
  END)
ORDER BY operation.created_at DESC, operation.id DESC
LIMIT sqlc.arg(result_limit);

-- The operation list has one query per sort, so that each reads its index in
-- order. Listing by creation passes an infinite coordinate for the first page.

-- name: ListOperationsByCreatedDesc :many
SELECT operation.id, operation.request_json, operation.created_at, operation.expires_at
FROM operations AS operation
WHERE (operation.created_at, operation.id) < (sqlc.arg(cursor_created_at)::timestamptz, sqlc.arg(cursor_operation_id)::uuid)
  AND (sqlc.narg(filter_endpoint_id)::uuid IS NULL OR EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND target.endpoint_id = sqlc.narg(filter_endpoint_id)::uuid
  ))
  AND (sqlc.narg(filter_from)::timestamptz IS NULL OR operation.created_at >= sqlc.narg(filter_from)::timestamptz)
  AND (sqlc.narg(filter_to)::timestamptz IS NULL OR operation.created_at < sqlc.narg(filter_to)::timestamptz)
  AND (sqlc.narg(filter_search)::text IS NULL OR operation.id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR operation.package_identity ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.endpoint_id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'))
  AND (sqlc.narg(filter_state)::text IS NULL OR sqlc.narg(filter_state)::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state <> 'cancelled') THEN 'cancelled'
      ELSE 'terminal'
  END)
ORDER BY operation.created_at DESC, operation.id DESC
LIMIT sqlc.arg(result_limit);

-- name: ListOperationsByCreatedAsc :many
SELECT operation.id, operation.request_json, operation.created_at, operation.expires_at
FROM operations AS operation
WHERE (operation.created_at, operation.id) > (sqlc.arg(cursor_created_at)::timestamptz, sqlc.arg(cursor_operation_id)::uuid)
  AND (sqlc.narg(filter_endpoint_id)::uuid IS NULL OR EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND target.endpoint_id = sqlc.narg(filter_endpoint_id)::uuid
  ))
  AND (sqlc.narg(filter_from)::timestamptz IS NULL OR operation.created_at >= sqlc.narg(filter_from)::timestamptz)
  AND (sqlc.narg(filter_to)::timestamptz IS NULL OR operation.created_at < sqlc.narg(filter_to)::timestamptz)
  AND (sqlc.narg(filter_search)::text IS NULL OR operation.id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR operation.package_identity ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.endpoint_id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'))
  AND (sqlc.narg(filter_state)::text IS NULL OR sqlc.narg(filter_state)::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state <> 'cancelled') THEN 'cancelled'
      ELSE 'terminal'
  END)
ORDER BY operation.created_at, operation.id
LIMIT sqlc.arg(result_limit);

-- name: ListOperationsByPackageDesc :many
SELECT operation.id, operation.request_json, operation.created_at, operation.expires_at
FROM operations AS operation
WHERE (sqlc.narg(cursor_operation_id)::uuid IS NULL
       OR (operation.package_identity, operation.created_at, operation.id) < (sqlc.narg(cursor_package_identity)::text, sqlc.narg(cursor_created_at)::timestamptz, sqlc.narg(cursor_operation_id)::uuid))
  AND (sqlc.narg(filter_endpoint_id)::uuid IS NULL OR EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND target.endpoint_id = sqlc.narg(filter_endpoint_id)::uuid
  ))
  AND (sqlc.narg(filter_from)::timestamptz IS NULL OR operation.created_at >= sqlc.narg(filter_from)::timestamptz)
  AND (sqlc.narg(filter_to)::timestamptz IS NULL OR operation.created_at < sqlc.narg(filter_to)::timestamptz)
  AND (sqlc.narg(filter_search)::text IS NULL OR operation.id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR operation.package_identity ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.endpoint_id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'))
  AND (sqlc.narg(filter_state)::text IS NULL OR sqlc.narg(filter_state)::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state <> 'cancelled') THEN 'cancelled'
      ELSE 'terminal'
  END)
ORDER BY operation.package_identity DESC, operation.created_at DESC, operation.id DESC
LIMIT sqlc.arg(result_limit);

-- name: ListOperationsByPackageAsc :many
SELECT operation.id, operation.request_json, operation.created_at, operation.expires_at
FROM operations AS operation
WHERE (sqlc.narg(cursor_operation_id)::uuid IS NULL
       OR (operation.package_identity, operation.created_at, operation.id) > (sqlc.narg(cursor_package_identity)::text, sqlc.narg(cursor_created_at)::timestamptz, sqlc.narg(cursor_operation_id)::uuid))
  AND (sqlc.narg(filter_endpoint_id)::uuid IS NULL OR EXISTS (
      SELECT 1 FROM operation_targets AS target
      WHERE target.operation_id = operation.id AND target.endpoint_id = sqlc.narg(filter_endpoint_id)::uuid
  ))
  AND (sqlc.narg(filter_from)::timestamptz IS NULL OR operation.created_at >= sqlc.narg(filter_from)::timestamptz)
  AND (sqlc.narg(filter_to)::timestamptz IS NULL OR operation.created_at < sqlc.narg(filter_to)::timestamptz)
  AND (sqlc.narg(filter_search)::text IS NULL OR operation.id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR operation.package_identity ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'
       OR EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.endpoint_id::text ILIKE '%' || sqlc.narg(filter_search)::text || '%' ESCAPE '\'))
  AND (sqlc.narg(filter_state)::text IS NULL OR sqlc.narg(filter_state)::text = CASE
      WHEN EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state IN ('queued', 'offered', 'acknowledged', 'running')) THEN 'active'
      WHEN NOT EXISTS (SELECT 1 FROM operation_targets AS target WHERE target.operation_id = operation.id AND target.state <> 'cancelled') THEN 'cancelled'
      ELSE 'terminal'
  END)
ORDER BY operation.package_identity, operation.created_at, operation.id
LIMIT sqlc.arg(result_limit);

-- name: CountOperationTargetsByState :many
SELECT operation_id,
    count(*) FILTER (WHERE state = 'queued')::bigint AS queued,
    count(*) FILTER (WHERE state = 'offered')::bigint AS offered,
    count(*) FILTER (WHERE state = 'acknowledged')::bigint AS acknowledged,
    count(*) FILTER (WHERE state = 'running')::bigint AS running,
    count(*) FILTER (WHERE state = 'succeeded')::bigint AS succeeded,
    count(*) FILTER (WHERE state = 'failed')::bigint AS failed,
    count(*) FILTER (WHERE state = 'cancelled')::bigint AS cancelled,
    count(*) FILTER (WHERE state = 'expired')::bigint AS expired,
    count(*) FILTER (WHERE state = 'target-authority-revoked')::bigint AS target_authority_revoked
FROM operation_targets
WHERE operation_id = ANY(sqlc.arg(operation_ids)::uuid[])
GROUP BY operation_id;

-- name: ListOperationGroupProvenance :many
SELECT operation_id, group_id, revision, name_snapshot, membership_digest, membership_count
FROM operation_device_group_provenance
WHERE operation_id = ANY(sqlc.arg(operation_ids)::uuid[]);

-- name: ListOperationCampaignChildren :many
SELECT operation_id, campaign_id, stage_number, batch_number
FROM operation_campaign_children
WHERE operation_id = ANY(sqlc.arg(operation_ids)::uuid[]);

-- name: GetOperationTargetCounts :one
SELECT
    count(*) FILTER (WHERE state = 'queued')::bigint AS queued,
    count(*) FILTER (WHERE state = 'offered')::bigint AS offered,
    count(*) FILTER (WHERE state = 'acknowledged')::bigint AS acknowledged,
    count(*) FILTER (WHERE state = 'running')::bigint AS running,
    count(*) FILTER (WHERE state = 'succeeded')::bigint AS succeeded,
    count(*) FILTER (WHERE state = 'failed')::bigint AS failed,
    count(*) FILTER (WHERE state = 'cancelled')::bigint AS cancelled,
    count(*) FILTER (WHERE state = 'expired')::bigint AS expired,
    count(*) FILTER (WHERE state = 'target-authority-revoked')::bigint AS target_authority_revoked
FROM operation_targets
WHERE operation_id = sqlc.arg(operation_id);

-- name: ListOperationTargets :many
SELECT target.endpoint_id, target.state, target.terminal_disposition,
       count(attempt.id)::bigint AS attempt_count,
       manifest.manifest_json, manifest.delivery_attempt_id,
       manifest.offer_digest, chunk.chunk_json
FROM operation_targets AS target
LEFT JOIN operation_delivery_attempts AS attempt
  ON (attempt.operation_id, attempt.endpoint_id) = (target.operation_id, target.endpoint_id)
LEFT JOIN operation_output_manifests AS manifest
  ON (manifest.operation_id, manifest.endpoint_id) = (target.operation_id, target.endpoint_id)
LEFT JOIN operation_output_chunks AS chunk
  ON (chunk.operation_id, chunk.endpoint_id, chunk.delivery_attempt_id, chunk.offer_digest) =
     (manifest.operation_id, manifest.endpoint_id, manifest.delivery_attempt_id, manifest.offer_digest)
 AND chunk.ordinal = 0
WHERE target.operation_id = sqlc.arg(operation_id)
  AND (sqlc.narg(endpoint_id)::uuid IS NULL OR target.endpoint_id = sqlc.narg(endpoint_id)::uuid)
GROUP BY target.endpoint_id, target.state, target.terminal_disposition,
         manifest.manifest_json, manifest.delivery_attempt_id,
         manifest.offer_digest, chunk.chunk_json
ORDER BY target.endpoint_id;

-- name: ListExpiredOperationTargetCandidates :many
SELECT target.endpoint_id, target.operation_id
FROM operation_targets AS target
JOIN operations AS operation ON operation.id = target.operation_id
WHERE target.state IN ('queued', 'offered', 'acknowledged')
  AND operation.expires_at <= sqlc.arg(now)
ORDER BY target.endpoint_id, target.operation_id
LIMIT sqlc.arg(result_limit);

-- name: ListReclaimableOperationAttempts :many
SELECT endpoint_id, operation_id, id AS delivery_attempt_id
FROM operation_delivery_attempts
WHERE state IN ('offered', 'acknowledged')
  AND lease_expires_at <= sqlc.arg(now)
ORDER BY endpoint_id, operation_id, id
LIMIT sqlc.arg(result_limit);
