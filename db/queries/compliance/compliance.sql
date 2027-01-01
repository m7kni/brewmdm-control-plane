-- name: GetContainmentReport :one
SELECT request_digest, accepted_at, outcome, compliance_status
FROM homebrew_containment_reports
WHERE device_id = sqlc.arg(device_id) AND execution_id = sqlc.arg(execution_id);

-- name: LockComplianceState :one
SELECT status, updated_at
FROM device_homebrew_compliance_state
WHERE device_id = sqlc.arg(device_id)
FOR UPDATE;

-- name: InsertContainmentReport :exec
INSERT INTO homebrew_containment_reports (
    device_id, execution_id, request_digest, operation, target_kind, target_identity,
    effective_revision, authenticated_envelope_digest, plan_digest, pre_state_digest,
    post_state_digest, outcome, compliance_status, accepted_at
) VALUES (
    sqlc.arg(device_id), sqlc.arg(execution_id), sqlc.arg(request_digest), sqlc.arg(operation),
    sqlc.arg(target_kind), sqlc.arg(target_identity), sqlc.arg(effective_revision),
    sqlc.arg(authenticated_envelope_digest), sqlc.arg(plan_digest), sqlc.arg(pre_state_digest),
    sqlc.narg(post_state_digest), sqlc.arg(outcome), sqlc.arg(compliance_status), sqlc.arg(accepted_at)
);

-- name: InsertContainmentUnexpectedChanges :exec
INSERT INTO homebrew_containment_unexpected_changes (
    device_id, execution_id, kind, identity, change_kind, admission
)
SELECT sqlc.arg(device_id), sqlc.arg(execution_id), change.kind, change.identity,
       change.change_kind, change.admission
FROM jsonb_to_recordset(sqlc.arg(changes)::jsonb)
    AS change(kind text, identity text, change_kind text, admission text);

-- name: UpsertComplianceState :one
INSERT INTO device_homebrew_compliance_state (
    device_id, status, first_violation_at, last_violation_at,
    latest_execution_id, latest_outcome, updated_at
) VALUES (
    sqlc.arg(device_id),
    CASE WHEN sqlc.arg(is_violation)::boolean THEN 'non-compliant' ELSE 'compliant' END,
    CASE WHEN sqlc.arg(is_violation)::boolean THEN sqlc.arg(accepted_at)::timestamptz ELSE NULL END,
    CASE WHEN sqlc.arg(is_violation)::boolean THEN sqlc.arg(accepted_at)::timestamptz ELSE NULL END,
    sqlc.arg(execution_id), sqlc.arg(outcome), sqlc.arg(accepted_at)
)
ON CONFLICT (device_id) DO UPDATE
SET status = CASE
        WHEN device_homebrew_compliance_state.status = 'non-compliant'
          OR sqlc.arg(is_violation)::boolean THEN 'non-compliant'
        WHEN device_homebrew_compliance_state.status = 'not-evaluated'
          AND sqlc.arg(outcome) <> 'executed-contained' THEN 'not-evaluated'
        ELSE 'compliant'
    END,
    first_violation_at = CASE
        WHEN device_homebrew_compliance_state.first_violation_at IS NOT NULL
            THEN device_homebrew_compliance_state.first_violation_at
        WHEN sqlc.arg(is_violation)::boolean THEN sqlc.arg(accepted_at)::timestamptz
        ELSE NULL
    END,
    last_violation_at = CASE
        WHEN sqlc.arg(is_violation)::boolean THEN sqlc.arg(accepted_at)::timestamptz
        ELSE device_homebrew_compliance_state.last_violation_at
    END,
    latest_execution_id = sqlc.arg(execution_id),
    latest_outcome = sqlc.arg(outcome),
    updated_at = sqlc.arg(accepted_at)
RETURNING status, first_violation_at, last_violation_at, latest_execution_id,
          latest_outcome, updated_at;

-- name: GetDeviceCompliance :one
SELECT endpoint.id AS device_id, state.status, state.first_violation_at,
       state.last_violation_at, state.latest_execution_id, state.latest_outcome,
       COALESCE(violation.execution_id::text, '')::text AS violation_execution_id,
       COALESCE(violation.outcome, '')::text AS violation_outcome
FROM managed_endpoints AS endpoint
LEFT JOIN device_homebrew_compliance_state AS state ON state.device_id = endpoint.id
LEFT JOIN LATERAL (
    SELECT report.execution_id, report.outcome
    FROM homebrew_containment_reports AS report
    WHERE state.status = 'non-compliant' AND report.device_id = state.device_id
      AND report.accepted_at = state.last_violation_at
      AND report.outcome IN ('containment-breach', 'containment-unknown')
    ORDER BY report.execution_id
    LIMIT 1
) AS violation ON true
WHERE endpoint.id = sqlc.arg(device_id);
