-- name: GetMDMADECredentialCoordinate :one
SELECT secret_reference, secret_version_locator,
       expires_at IS NULL AND account_hint IS NULL AND server_uuid IS NULL AND server_name IS NULL AS quarantined
FROM mdm_instance_credentials WHERE credential_kind = 'ade-token';

-- name: LockMDMADECredentialCoordinate :one
SELECT secret_reference, secret_version_locator,
       expires_at IS NULL AND account_hint IS NULL AND server_uuid IS NULL AND server_name IS NULL AS quarantined
FROM mdm_instance_credentials WHERE credential_kind = 'ade-token' FOR UPDATE;

-- name: GetMDMADEActiveBinding :one
SELECT t.dek_generation, t.aad_version, t.nonce, t.ciphertext, t.tag,
       c.server_uuid, c.server_name, c.account_hint, c.expires_at
FROM mdm_ade_token_custody t
JOIN mdm_instance_credentials c ON c.secret_version_locator = t.custody_id::text
WHERE c.credential_kind = 'ade-token'
  AND c.secret_reference = sqlc.arg(secret_reference)
  AND c.secret_version_locator = sqlc.arg(secret_version_locator);

-- name: CreateMDMADETokenCustody :exec
INSERT INTO mdm_ade_token_custody (custody_id, dek_generation, aad_version, nonce, ciphertext, tag)
VALUES (sqlc.arg(custody_id), sqlc.arg(dek_generation), sqlc.arg(aad_version), sqlc.arg(nonce), sqlc.arg(ciphertext), sqlc.arg(tag));

-- name: ActivateMDMADETokenCustody :exec
INSERT INTO mdm_instance_credentials (credential_kind, secret_reference, secret_version_locator, expires_at, account_hint, server_uuid, server_name)
VALUES ('ade-token', sqlc.arg(secret_reference), sqlc.arg(secret_version_locator), sqlc.arg(expires_at), sqlc.arg(account_hint), sqlc.arg(server_uuid), sqlc.arg(server_name))
ON CONFLICT (credential_kind) DO UPDATE SET
    secret_reference = EXCLUDED.secret_reference, secret_version_locator = EXCLUDED.secret_version_locator,
    expires_at = EXCLUDED.expires_at, account_hint = EXCLUDED.account_hint,
    server_uuid = EXCLUDED.server_uuid, server_name = EXCLUDED.server_name,
    ade_cursor = NULL, ade_cursor_observed_at = NULL, updated_at = clock_timestamp();
