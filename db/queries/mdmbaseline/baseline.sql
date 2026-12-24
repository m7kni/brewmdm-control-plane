-- name: LockBaselineBindingRevisions :exec
SELECT pg_advisory_xact_lock(hashtextextended('brewmdm.mdm-baseline.binding-revision', 0));

-- name: NextBaselineBindingRevision :one
SELECT (COALESCE(MAX(revision), 0) + 1)::bigint AS revision FROM mdm_baseline_binding_revisions;

-- name: InsertBaselineBindingRevision :one
INSERT INTO mdm_baseline_binding_revisions (
    id, revision, dek_generation, aad_version, nonce, ciphertext, tag, value_count, grant_count, created_by_user_id, created_at
) VALUES (
    @id, @revision, @dek_generation, @aad_version, @nonce, @ciphertext, @tag, @value_count, @grant_count, @created_by_user_id, @created_at
)
RETURNING id, revision, value_count, grant_count, created_at;

-- name: GetBaselineBindingRevisionSealed :one
SELECT id, revision, dek_generation, aad_version, nonce, ciphertext, tag, value_count, grant_count, created_at
FROM mdm_baseline_binding_revisions
WHERE revision = @revision;

-- name: ListBaselineBindingRevisions :many
SELECT revision, value_count, grant_count, created_at
FROM mdm_baseline_binding_revisions
WHERE revision > @after
ORDER BY revision ASC
LIMIT @page_limit;
