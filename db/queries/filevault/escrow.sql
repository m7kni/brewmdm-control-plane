-- name: GetActiveMDMFileVaultEscrowKey :one
SELECT id, epoch, certificate_der, certificate_digest
FROM mdm_filevault_escrow_keys WHERE state = 'active';

-- name: NextMDMFileVaultEscrowEpoch :one
SELECT (COALESCE(MAX(epoch), 0) + 1)::bigint FROM mdm_filevault_escrow_keys;

-- name: DemoteActiveMDMFileVaultEscrowKey :execrows
UPDATE mdm_filevault_escrow_keys SET state = 'decrypt_only' WHERE state = 'active';

-- name: InsertMDMFileVaultEscrowKey :exec
INSERT INTO mdm_filevault_escrow_keys
    (id, epoch, state, certificate_der, certificate_digest, dek_generation,
     aad_version, key_nonce, key_ciphertext, key_tag, created_at)
VALUES ($1, $2, 'active', $3, $4, $5, $6, $7, $8, $9, clock_timestamp());

-- name: GetMDMFileVaultEscrowKeyPrivateMaterial :one
SELECT dek_generation, aad_version, key_nonce, key_ciphertext, key_tag
FROM mdm_filevault_escrow_keys WHERE id = $1;
