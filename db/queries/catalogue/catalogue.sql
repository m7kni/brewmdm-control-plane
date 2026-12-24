-- name: LockCatalogueRequest :one
SELECT id, package_kind, package_identity, creator_kind, creator_user_id,
       creator_device_id, requester_local_uid, requester_audit_session_id,
       justification, state, created_at, state_changed_at, state_changed_by_user_id,
       rejection_reason, proposed_policy_revision_id
FROM catalogue_requests
WHERE id = sqlc.arg(id)
FOR UPDATE;

-- name: LockCurrentCataloguePolicyBaseline :one
-- Approval reads and locks the singleton pointer and its selected immutable
-- baseline together. A proposal can therefore only be built against the
-- active revision observed in the approving transaction.
SELECT baseline.id, baseline.revision, baseline.canonical_payload,
       baseline.canonical_payload_digest
FROM policy_state AS state
JOIN policy_baselines AS baseline
  ON baseline.revision = state.current_baseline_revision
WHERE state.singleton AND state.current_baseline_revision > 0
FOR UPDATE OF state, baseline;

-- name: ListCatalogueRequestsByCreatedAt :many
-- Awaiting activation lists every approved request with no activated revision, drafts on an older baseline included.
SELECT sqlc.embed(request), coalesce(activated.revision, 0)::bigint AS activated_policy_revision
FROM catalogue_requests AS request
LEFT JOIN policy_baselines AS activated ON activated.id = request.proposed_policy_revision_id
WHERE (sqlc.narg(search)::text IS NULL
       OR position(lower(sqlc.narg(search)::text) IN lower(request.package_identity)) > 0
       OR position(lower(sqlc.narg(search)::text) IN request.id::text) > 0
       OR position(lower(sqlc.narg(search)::text) IN coalesce(request.creator_user_id::text, '')) > 0
       OR position(lower(sqlc.narg(search)::text) IN coalesce(request.creator_device_id::text, '')) > 0)
  AND (sqlc.narg(state)::text IS NULL OR request.state = sqlc.narg(state)::text
       OR (sqlc.narg(state)::text = 'approved-awaiting-activation' AND request.state = 'approved' AND activated.id IS NULL))
  AND (sqlc.narg(package_kind)::text IS NULL OR request.package_kind = sqlc.narg(package_kind)::text)
  AND (sqlc.narg(creator_kind)::text IS NULL OR request.creator_kind = sqlc.narg(creator_kind)::text)
  AND (sqlc.narg(after_created_at)::timestamptz IS NULL
       OR (sqlc.arg(ascending)::bool AND (request.created_at, request.id) > (sqlc.narg(after_created_at)::timestamptz, sqlc.narg(after_id)::uuid))
       OR (NOT sqlc.arg(ascending)::bool AND (request.created_at, request.id) < (sqlc.narg(after_created_at)::timestamptz, sqlc.narg(after_id)::uuid)))
ORDER BY
  CASE WHEN sqlc.arg(ascending)::bool THEN request.created_at END ASC,
  CASE WHEN NOT sqlc.arg(ascending)::bool THEN request.created_at END DESC,
  CASE WHEN sqlc.arg(ascending)::bool THEN request.id END ASC,
  CASE WHEN NOT sqlc.arg(ascending)::bool THEN request.id END DESC
LIMIT sqlc.arg(page_limit);

-- name: ListCatalogueRequestsByIdentity :many
SELECT sqlc.embed(request), coalesce(activated.revision, 0)::bigint AS activated_policy_revision
FROM catalogue_requests AS request
LEFT JOIN policy_baselines AS activated ON activated.id = request.proposed_policy_revision_id
WHERE (sqlc.narg(search)::text IS NULL
       OR position(lower(sqlc.narg(search)::text) IN lower(request.package_identity)) > 0
       OR position(lower(sqlc.narg(search)::text) IN request.id::text) > 0
       OR position(lower(sqlc.narg(search)::text) IN coalesce(request.creator_user_id::text, '')) > 0
       OR position(lower(sqlc.narg(search)::text) IN coalesce(request.creator_device_id::text, '')) > 0)
  AND (sqlc.narg(state)::text IS NULL OR request.state = sqlc.narg(state)::text
       OR (sqlc.narg(state)::text = 'approved-awaiting-activation' AND request.state = 'approved' AND activated.id IS NULL))
  AND (sqlc.narg(package_kind)::text IS NULL OR request.package_kind = sqlc.narg(package_kind)::text)
  AND (sqlc.narg(creator_kind)::text IS NULL OR request.creator_kind = sqlc.narg(creator_kind)::text)
  AND (sqlc.narg(after_identity)::text IS NULL
       OR (sqlc.arg(ascending)::bool AND (request.package_identity, request.id) > (sqlc.narg(after_identity)::text, sqlc.narg(after_id)::uuid))
       OR (NOT sqlc.arg(ascending)::bool AND (request.package_identity, request.id) < (sqlc.narg(after_identity)::text, sqlc.narg(after_id)::uuid)))
ORDER BY
  CASE WHEN sqlc.arg(ascending)::bool THEN request.package_identity END ASC,
  CASE WHEN NOT sqlc.arg(ascending)::bool THEN request.package_identity END DESC,
  CASE WHEN sqlc.arg(ascending)::bool THEN request.id END ASC,
  CASE WHEN NOT sqlc.arg(ascending)::bool THEN request.id END DESC
LIMIT sqlc.arg(page_limit);

-- name: GetCatalogueProposalActivatedRevision :one
SELECT coalesce((SELECT revision FROM policy_baselines WHERE id = sqlc.arg(proposal_id)::uuid), 0)::bigint AS revision;

-- name: GetCatalogueRequestCurrentProposalState :one
SELECT p.active_baseline_revision,
       EXISTS (SELECT 1 FROM policy_baselines AS b WHERE b.id = p.id)::bool AS activated
FROM catalogue_request_policy_proposals AS p
WHERE p.id = sqlc.arg(proposal_id)::uuid AND p.request_id = sqlc.arg(request_id)::uuid;

-- name: GetCatalogueRequestMutationReceipt :one
SELECT idempotency_digest, request_fingerprint, request_id, actor_user_id, action, recorded_at
FROM catalogue_request_mutation_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest);

-- name: InsertCatalogueRequest :exec
INSERT INTO catalogue_requests (
    id, package_kind, package_identity, creator_kind, creator_user_id,
    creator_device_id, requester_local_uid, requester_audit_session_id,
    justification, state, created_at, state_changed_at
) VALUES (
    sqlc.arg(id), sqlc.arg(package_kind), sqlc.arg(package_identity), sqlc.arg(creator_kind),
    sqlc.narg(creator_user_id), sqlc.narg(creator_device_id), sqlc.narg(requester_local_uid),
    sqlc.narg(requester_audit_session_id), sqlc.arg(justification), 'pending',
    sqlc.arg(created_at), sqlc.arg(state_changed_at)
);

-- name: InsertCatalogueRequestPolicyProposal :exec
INSERT INTO catalogue_request_policy_proposals (
    id, request_id, active_baseline_id, active_baseline_revision, canonical_payload,
    canonical_payload_digest, proposed_by_user_id, proposed_at
) VALUES (
    sqlc.arg(id), sqlc.arg(request_id), sqlc.arg(active_baseline_id),
    sqlc.arg(active_baseline_revision), sqlc.arg(canonical_payload),
    sqlc.arg(canonical_payload_digest), sqlc.arg(proposed_by_user_id), sqlc.arg(proposed_at)
);

-- name: ApproveCatalogueRequest :execrows
UPDATE catalogue_requests
SET state = 'approved', state_changed_at = sqlc.arg(state_changed_at),
    state_changed_by_user_id = sqlc.arg(state_changed_by_user_id),
    proposed_policy_revision_id = sqlc.arg(proposed_policy_revision_id)
WHERE id = sqlc.arg(id) AND state = 'pending';

-- name: RebaseCatalogueRequest :execrows
UPDATE catalogue_requests
SET proposed_policy_revision_id = sqlc.arg(proposed_policy_revision_id)
WHERE id = sqlc.arg(id)
  AND state = 'approved'
  AND proposed_policy_revision_id = sqlc.arg(previous_proposal_id)::uuid;

-- name: RejectCatalogueRequest :execrows
UPDATE catalogue_requests
SET state = 'rejected', state_changed_at = sqlc.arg(state_changed_at),
    state_changed_by_user_id = sqlc.arg(state_changed_by_user_id),
    rejection_reason = sqlc.arg(rejection_reason)
WHERE id = sqlc.arg(id) AND state = 'pending';

-- name: WithdrawCatalogueRequest :execrows
UPDATE catalogue_requests
SET state = 'withdrawn', state_changed_at = sqlc.arg(state_changed_at)
WHERE id = sqlc.arg(id) AND state = 'pending';

-- name: InsertCatalogueRequestMutationReceipt :exec
INSERT INTO catalogue_request_mutation_receipts (
    idempotency_digest, request_fingerprint, request_id, actor_user_id, action, recorded_at
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint), sqlc.arg(request_id),
    sqlc.narg(actor_user_id), sqlc.arg(action), sqlc.arg(recorded_at)
);
