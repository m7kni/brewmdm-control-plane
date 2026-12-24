-- Operator receipts are actor-scoped durable replay coordinates. The service
-- holds this transaction advisory lock before reading any target or effect.
-- name: LockMDMDeclarationOperatorReceipt :exec
SELECT pg_advisory_xact_lock(
    hashtextextended(encode(sqlc.arg(idempotency_digest)::bytea, 'hex'), 0)
);

-- name: GetMDMDeclarationOperatorReceipt :one
SELECT idempotency_digest, actor_user_id, operation, request_fingerprint,
       response_status, response_json, created_at
FROM mdm_declaration_operator_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest);

-- name: CreateMDMDeclarationOperatorReceipt :exec
INSERT INTO mdm_declaration_operator_receipts (
    idempotency_digest, actor_user_id, operation, request_fingerprint,
    response_status, response_json, created_at
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(actor_user_id), sqlc.arg(operation),
    sqlc.arg(request_fingerprint), sqlc.arg(response_status),
    sqlc.arg(response_json), sqlc.arg(created_at)
);

-- name: GetMDMDeclarationOperatorAssignment :one
SELECT id
FROM mdm_declaration_assignments
WHERE declaration_id = sqlc.arg(declaration_id)
  AND enrolment_id = sqlc.arg(enrolment_id);

-- name: GetMDMDeclarationOperatorByIdentifier :one
SELECT id, declaration_class, declaration_type, identifier
FROM mdm_declarations
WHERE identifier = sqlc.arg(identifier);

-- name: GetMDMDeclarationOperatorRevision :one
SELECT declaration.id, declaration.declaration_class, declaration.declaration_type,
       declaration.identifier, revision.id AS revision_id,
       revision.server_token, revision.payload
FROM mdm_declarations AS declaration
JOIN mdm_declaration_revisions AS revision
  ON revision.id = declaration.current_revision_id
 AND revision.declaration_id = declaration.id
WHERE declaration.id = sqlc.arg(declaration_id);

-- name: GetMDMDeclarationOperatorRevisionByPayload :one
SELECT revision.id
FROM mdm_declaration_revisions AS revision
WHERE revision.declaration_id = sqlc.arg(declaration_id)
  AND revision.payload = sqlc.arg(payload)::jsonb
LIMIT 1;
