-- name: CreateMDMPushCustody :execrows
INSERT INTO mdm_push_custody (
    custody_id, custody_version, dek_generation, aad_version,
    key_nonce, key_ciphertext, key_tag, public_key_der, public_key_digest,
    created_at, updated_at
) VALUES (
    sqlc.arg(custody_id), 1, sqlc.arg(dek_generation), sqlc.arg(aad_version),
    sqlc.arg(key_nonce), sqlc.arg(key_ciphertext), sqlc.arg(key_tag),
    sqlc.arg(public_key_der), sqlc.arg(public_key_digest),
    sqlc.arg(created_at), sqlc.arg(created_at)
)
ON CONFLICT (custody_id) DO NOTHING;

-- name: GetMDMPushCustody :one
SELECT custody_id, custody_version, dek_generation, aad_version,
       key_nonce, key_ciphertext, key_tag, public_key_der, public_key_digest,
       certificate_record_id, certificate_nonce, certificate_ciphertext, certificate_tag,
       certificate_digest, created_at, updated_at
FROM mdm_push_custody
WHERE custody_id = sqlc.arg(custody_id);

-- name: LockMDMPushCustody :one
SELECT custody_id, custody_version, dek_generation, aad_version,
       key_nonce, key_ciphertext, key_tag, public_key_der, public_key_digest,
       certificate_record_id, certificate_nonce, certificate_ciphertext, certificate_tag,
       certificate_digest, created_at, updated_at
FROM mdm_push_custody
WHERE custody_id = sqlc.arg(custody_id)
FOR UPDATE;

-- name: AttachMDMPushCertificate :execrows
UPDATE mdm_push_custody
SET custody_version = 2,
    certificate_record_id = sqlc.arg(certificate_record_id),
    certificate_nonce = sqlc.arg(certificate_nonce),
    certificate_ciphertext = sqlc.arg(certificate_ciphertext),
    certificate_tag = sqlc.arg(certificate_tag),
    certificate_digest = sqlc.arg(certificate_digest),
    updated_at = sqlc.arg(updated_at)
WHERE custody_id = sqlc.arg(custody_id)
  AND custody_version = 1;

-- name: GetMDMPushCredentialCoordinate :one
SELECT secret_reference, secret_version_locator, push_topic, expires_at
FROM mdm_instance_credentials
WHERE credential_kind = 'push-certificate';
