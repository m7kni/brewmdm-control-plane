-- OIDC has one provider-neutral connection per BrewMDM instance. Its client
-- secret is deliberately reference-only: plaintext never enters this schema.
CREATE TABLE oidc_connections (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    issuer text NOT NULL UNIQUE CHECK (issuer ~ '^https://[^[:space:]]+$'),
    client_id text NOT NULL CHECK (client_id <> ''),
    client_secret_reference text NOT NULL CHECK (client_secret_reference ~ '^secret://oidc/[A-Za-z0-9._~-]+$'),
    client_secret_version_locator text NOT NULL CHECK (client_secret_version_locator ~ '^version/[1-9][0-9]*$'),
    token_endpoint_auth_method text NOT NULL CHECK (token_endpoint_auth_method = 'client_secret_basic'),
    redirect_uri text NOT NULL CHECK (redirect_uri ~ '^https://[^[:space:]]+$'),
    discovery_document_uri text NOT NULL CHECK (discovery_document_uri ~ '^https://[^[:space:]]+$'),
    discovery_document_digest bytea NOT NULL CHECK (octet_length(discovery_document_digest) = 32),
    authorization_endpoint text NOT NULL CHECK (authorization_endpoint ~ '^https://[^[:space:]]+$'),
    token_endpoint text NOT NULL CHECK (token_endpoint ~ '^https://[^[:space:]]+$'),
    jwks_uri text NOT NULL CHECK (jwks_uri ~ '^https://[^[:space:]]+$'),
    jit_enabled boolean NOT NULL DEFAULT false,
    config_revision bigint NOT NULL CHECK (config_revision > 0),
    config_digest bytea NOT NULL CHECK (octet_length(config_digest) = 32),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz,
    CHECK ((state = 'active') = (disabled_at IS NULL))
);

-- Issuer is intentionally copied into the identity key. Reconfiguring an
-- issuer cannot make an old subject link authenticate under the new issuer.
CREATE TABLE oidc_identities (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL REFERENCES oidc_connections (id),
    issuer text NOT NULL CHECK (issuer ~ '^https://[^[:space:]]+$'),
    subject text NOT NULL CHECK (subject <> ''),
    user_id uuid NOT NULL REFERENCES users (id),
    state text NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz,
    UNIQUE (connection_id, issuer, subject),
    UNIQUE (connection_id, user_id),
    UNIQUE (id, user_id),
    CHECK ((state = 'active') = (disabled_at IS NULL))
);

ALTER TABLE sessions
    ADD CONSTRAINT sessions_oidc_identity_user_fkey
    FOREIGN KEY (oidc_identity_id, user_id)
    REFERENCES oidc_identities (id, user_id);

-- state is persisted only as a fixed-length digest. PKCE verifier and nonce
-- are envelope-encrypted by the OIDC service before this table is written.
CREATE TABLE oidc_authorization_attempts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    connection_id uuid NOT NULL REFERENCES oidc_connections (id),
    connection_config_revision bigint NOT NULL CHECK (connection_config_revision > 0),
    connection_config_digest bytea NOT NULL CHECK (octet_length(connection_config_digest) = 32),
    state_digest bytea NOT NULL UNIQUE CHECK (octet_length(state_digest) = 32),
    browser_correlation_digest bytea NOT NULL CHECK (octet_length(browser_correlation_digest) = 32),
    nonce_nonce bytea NOT NULL CHECK (octet_length(nonce_nonce) = 12),
    nonce_ciphertext bytea NOT NULL CHECK (octet_length(nonce_ciphertext) > 0),
    nonce_tag bytea NOT NULL CHECK (octet_length(nonce_tag) = 16),
    code_verifier_nonce bytea NOT NULL CHECK (octet_length(code_verifier_nonce) = 12),
    code_verifier_ciphertext bytea NOT NULL CHECK (octet_length(code_verifier_ciphertext) > 0),
    code_verifier_tag bytea NOT NULL CHECK (octet_length(code_verifier_tag) = 16),
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (expires_at > created_at)
);

CREATE INDEX oidc_authorization_attempts_unconsumed_idx
    ON oidc_authorization_attempts (expires_at, id)
    WHERE consumed_at IS NULL;

REVOKE ALL ON oidc_connections, oidc_identities, oidc_authorization_attempts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON oidc_connections, oidc_identities, oidc_authorization_attempts TO brewmdm_app;
