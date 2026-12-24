-- name: GetMirrorAssignmentInstance :one
SELECT instance_id
FROM brewmdm_instance_identity
WHERE singleton;

-- name: InsertMirrorAssignment :exec
INSERT INTO mirror_assignments (
    assignment_id, instance_id, assignment_revision,
    materialisation_plan_id, materialisation_plan_digest,
    assignment_raw, assignment_digest, created_by_owner_user_id
) VALUES (
    sqlc.arg(assignment_id), sqlc.arg(instance_id), sqlc.arg(assignment_revision),
    sqlc.arg(materialisation_plan_id), sqlc.arg(materialisation_plan_digest),
    sqlc.arg(assignment_raw), sqlc.arg(assignment_digest), sqlc.arg(created_by_owner_user_id)
);

-- name: GetMirrorAssignmentPublicationReceipt :one
SELECT request_fingerprint, assignment_id, actor_owner_user_id
FROM mirror_assignment_publication_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest);

-- name: InsertMirrorAssignmentPublicationReceipt :exec
INSERT INTO mirror_assignment_publication_receipts (
    idempotency_digest, request_fingerprint, assignment_id, actor_owner_user_id
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint),
    sqlc.arg(assignment_id), sqlc.arg(actor_owner_user_id)
);

-- name: InsertMirrorAssignmentTarget :execrows
INSERT INTO mirror_assignment_targets (assignment_id, endpoint_id)
SELECT sqlc.arg(assignment_id), endpoint.id
FROM managed_endpoints AS endpoint
WHERE endpoint.id = sqlc.arg(endpoint_id)
  AND endpoint.status = 'active';

-- name: GetMirrorAssignmentForEndpoint :one
SELECT assignment.assignment_raw, assignment.assignment_digest, assignment.assignment_id, assignment.assignment_revision
FROM mirror_assignments AS assignment
JOIN mirror_assignment_targets AS target ON target.assignment_id = assignment.assignment_id
WHERE target.endpoint_id = sqlc.arg(endpoint_id)
  AND assignment.assignment_id = sqlc.arg(assignment_id)
  AND assignment.assignment_revision = sqlc.arg(assignment_revision);

-- name: GetCurrentMirrorAssignmentForEndpoint :one
SELECT assignment.assignment_raw, assignment.assignment_digest, assignment.assignment_id, assignment.assignment_revision
FROM mirror_assignments AS assignment
JOIN mirror_assignment_targets AS target ON target.assignment_id = assignment.assignment_id
LEFT JOIN mirror_assignment_latest_withdrawals AS withdrawal ON withdrawal.endpoint_id = target.endpoint_id
WHERE target.endpoint_id = sqlc.arg(endpoint_id)
  AND assignment.assignment_revision > COALESCE(withdrawal.assignment_revision, 0)
ORDER BY assignment.assignment_revision DESC
LIMIT 1;

-- name: EnsureMirrorAssignmentEndpointState :exec
INSERT INTO mirror_assignment_endpoint_state (endpoint_id, highest_assignment_id, highest_assignment_revision, highest_assignment_digest)
VALUES (sqlc.arg(endpoint_id), sqlc.arg(assignment_id), sqlc.arg(assignment_revision), sqlc.arg(assignment_digest))
ON CONFLICT (endpoint_id) DO NOTHING;

-- name: LockMirrorAssignmentEndpointState :one
SELECT endpoint_id, highest_assignment_id, highest_assignment_revision, highest_assignment_digest, effective_state
FROM mirror_assignment_endpoint_state
WHERE endpoint_id = sqlc.arg(endpoint_id)
FOR UPDATE;

-- name: GetMirrorAssignmentEvent :one
SELECT instance_id, endpoint_id, event_kind, event_raw
FROM mirror_assignment_events
WHERE event_id = sqlc.arg(event_id);

-- name: InsertMirrorAssignmentEvent :exec
INSERT INTO mirror_assignment_events (instance_id, endpoint_id, event_kind, event_id, event_raw)
VALUES (sqlc.arg(instance_id), sqlc.arg(endpoint_id), sqlc.arg(event_kind), sqlc.arg(event_id), sqlc.arg(event_raw));

-- name: UpsertMirrorAssignmentEndpointState :exec
INSERT INTO mirror_assignment_endpoint_state (endpoint_id, highest_assignment_id, highest_assignment_revision, highest_assignment_digest, effective_state, effective_at)
VALUES (sqlc.arg(endpoint_id), sqlc.arg(assignment_id), sqlc.arg(assignment_revision), sqlc.arg(assignment_digest), sqlc.narg(effective_state), CASE WHEN sqlc.narg(effective_state)::text IS NULL THEN NULL ELSE clock_timestamp() END)
ON CONFLICT (endpoint_id) DO UPDATE
SET highest_assignment_id = EXCLUDED.highest_assignment_id,
    highest_assignment_revision = EXCLUDED.highest_assignment_revision,
    highest_assignment_digest = EXCLUDED.highest_assignment_digest,
    effective_state = EXCLUDED.effective_state,
    effective_at = EXCLUDED.effective_at;
