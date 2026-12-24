CREATE TABLE mdm_push_custody (
    custody_id uuid PRIMARY KEY,
    custody_version smallint NOT NULL CHECK (custody_version IN (1, 2)),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    key_nonce bytea NOT NULL CHECK (octet_length(key_nonce) = 12),
    key_ciphertext bytea NOT NULL CHECK (octet_length(key_ciphertext) > 0),
    key_tag bytea NOT NULL CHECK (octet_length(key_tag) = 16),
    public_key_der bytea NOT NULL CHECK (octet_length(public_key_der) > 0),
    public_key_digest bytea NOT NULL CHECK (octet_length(public_key_digest) = 32),
    certificate_record_id uuid UNIQUE,
    certificate_nonce bytea CHECK (certificate_nonce IS NULL OR octet_length(certificate_nonce) = 12),
    certificate_ciphertext bytea CHECK (certificate_ciphertext IS NULL OR octet_length(certificate_ciphertext) > 0),
    certificate_tag bytea CHECK (certificate_tag IS NULL OR octet_length(certificate_tag) = 16),
    certificate_digest bytea CHECK (certificate_digest IS NULL OR octet_length(certificate_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (
        (custody_version = 1 AND certificate_record_id IS NULL AND certificate_nonce IS NULL AND certificate_ciphertext IS NULL
            AND certificate_tag IS NULL AND certificate_digest IS NULL)
        OR
        (custody_version = 2 AND certificate_record_id IS NOT NULL AND certificate_nonce IS NOT NULL AND certificate_ciphertext IS NOT NULL
            AND certificate_tag IS NOT NULL AND certificate_digest IS NOT NULL)
    )
);

REVOKE ALL ON mdm_push_custody FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_push_custody TO brewmdm_app;
GRANT UPDATE (custody_version, certificate_record_id, certificate_nonce, certificate_ciphertext,
    certificate_tag, certificate_digest, updated_at) ON mdm_push_custody TO brewmdm_app;
