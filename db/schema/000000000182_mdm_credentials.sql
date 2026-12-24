-- Escrow values are ciphertext components only. The instance DEK remains in
-- the existing envelope and secret-store custody path, not in this schema.
CREATE TABLE mdm_device_escrow (
    id uuid PRIMARY KEY,
    device_channel_id varchar(255) NOT NULL REFERENCES mdm_devices(device_channel_id) ON DELETE CASCADE ON UPDATE CASCADE,
    token_kind text NOT NULL CHECK (token_kind IN ('bootstrap', 'unlock')),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (device_channel_id, token_kind)
);

-- Credential metadata references versioned custody. Push coordinates address
-- envelope-encrypted PostgreSQL rows in schema 185; this table holds no key bytes.
CREATE TABLE mdm_instance_credentials (
    credential_kind text PRIMARY KEY CHECK (credential_kind IN ('push-certificate', 'ade-token', 'apps-and-books-token')),
    secret_reference text NOT NULL CHECK (length(secret_reference) > 0),
    secret_version_locator text NOT NULL CHECK (length(secret_version_locator) > 0),
    push_topic varchar(255),
    expires_at timestamptz,
    account_hint text,
    ade_cursor text,
    ade_cursor_observed_at timestamptz,
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((ade_cursor IS NULL) = (ade_cursor_observed_at IS NULL)),
    CHECK (
        (credential_kind = 'push-certificate' AND push_topic IS NOT NULL AND expires_at IS NOT NULL AND account_hint IS NOT NULL AND ade_cursor IS NULL)
        OR (credential_kind = 'ade-token' AND push_topic IS NULL AND expires_at IS NULL AND account_hint IS NULL)
        OR (credential_kind = 'apps-and-books-token' AND push_topic IS NULL AND ade_cursor IS NULL AND expires_at IS NULL)
    )
);

REVOKE ALL ON mdm_device_escrow, mdm_instance_credentials FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_device_escrow, mdm_instance_credentials TO brewmdm_app;
GRANT UPDATE (id, dek_generation, aad_version, nonce, ciphertext, tag, updated_at) ON mdm_device_escrow TO brewmdm_app;
GRANT UPDATE (secret_reference, secret_version_locator, push_topic, expires_at, account_hint,
    ade_cursor, ade_cursor_observed_at, updated_at) ON mdm_instance_credentials TO brewmdm_app;

-- A singleton durable hand-off between the public signing ceremony and the
-- operator's returned push certificate. It carries only public CSR bytes and
-- immutable custody coordinates; private keys never enter PostgreSQL.
CREATE TABLE mdm_push_onboarding_sessions (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    onboarding_id uuid NOT NULL UNIQUE,
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    key_secret_reference text NOT NULL CHECK (length(key_secret_reference) > 0),
    key_secret_version_locator text NOT NULL CHECK (length(key_secret_version_locator) > 0),
    csr_der bytea NOT NULL CHECK (octet_length(csr_der) BETWEEN 1 AND 16384),
    csr_digest bytea NOT NULL CHECK (octet_length(csr_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON mdm_push_onboarding_sessions FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_push_onboarding_sessions TO brewmdm_app;
-- PostgreSQL requires an UPDATE privilege for SELECT FOR UPDATE. Only the
-- constrained singleton marker is writable; custody and CSR facts stay immutable.
GRANT UPDATE (singleton) ON mdm_push_onboarding_sessions TO brewmdm_app;
