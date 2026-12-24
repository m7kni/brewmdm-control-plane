-- name: GetInstanceDEKEnvelope :one
SELECT instance_id, dek_generation, envelope_revision, wrapping_key_version, aad_version, nonce, ciphertext, tag
FROM instance_dek_envelopes
WHERE singleton;

-- name: GetInstanceDEKEnvelopeForRewrap :one
SELECT instance_id, dek_generation, envelope_revision, wrapping_key_version, aad_version, nonce, ciphertext, tag
FROM instance_dek_envelopes
WHERE singleton
FOR UPDATE;

-- name: GetActiveEmailIdentityCiphertextForLookup :one
SELECT nonce, ciphertext, tag
FROM user_email_identities
WHERE id = sqlc.arg(email_identity_id)
  AND user_id = sqlc.arg(user_id)
  AND blind_index_version = sqlc.arg(blind_index_version)
  AND blind_index = sqlc.arg(blind_index)
  AND state = 'active'
FOR UPDATE;

-- name: InsertInstanceDEKEnvelope :one
INSERT INTO instance_dek_envelopes (
    singleton, instance_id, dek_generation, envelope_revision,
    wrapping_key_version, aad_version, nonce, ciphertext, tag, created_at, replaced_at
) VALUES (true, sqlc.arg(instance_id), sqlc.arg(dek_generation), 1,
          sqlc.arg(wrapping_key_version), sqlc.arg(aad_version), sqlc.arg(nonce),
          sqlc.arg(ciphertext), sqlc.arg(tag), sqlc.arg(created_at), sqlc.arg(created_at))
ON CONFLICT DO NOTHING
RETURNING singleton;

-- name: CommitInstanceDEKRewrap :one
UPDATE instance_dek_envelopes
SET envelope_revision = envelope_revision + 1,
    wrapping_key_version = sqlc.arg(wrapping_key_version),
    aad_version = sqlc.arg(aad_version),
    nonce = sqlc.arg(nonce),
    ciphertext = sqlc.arg(ciphertext),
    tag = sqlc.arg(tag),
    replaced_at = sqlc.arg(replaced_at)
WHERE singleton
  AND envelope_revision = sqlc.arg(expected_envelope_revision)
  AND wrapping_key_version = sqlc.arg(expected_wrapping_key_version)
  AND wrapping_key_version < sqlc.arg(wrapping_key_version)
  AND dek_generation = sqlc.arg(expected_dek_generation)
RETURNING envelope_revision;

-- name: GetInstanceDEKEnvelopeForShare :one
SELECT instance_id, dek_generation, envelope_revision, wrapping_key_version, aad_version, nonce, ciphertext, tag
FROM instance_dek_envelopes
WHERE singleton
FOR SHARE;
