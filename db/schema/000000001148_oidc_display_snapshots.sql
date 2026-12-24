-- Ciphertext-only display metadata. This row grants no authentication or recovery authority.
CREATE TABLE oidc_display_snapshots (
    oidc_identity_id uuid PRIMARY KEY,
    user_id uuid NOT NULL,
    format_version smallint NOT NULL DEFAULT 1 CHECK (format_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (oidc_identity_id, user_id) REFERENCES oidc_identities (id, user_id) ON DELETE CASCADE
);

REVOKE ALL ON oidc_display_snapshots FROM PUBLIC;
GRANT SELECT, INSERT ON oidc_display_snapshots TO brewmdm_app;
GRANT UPDATE (nonce, ciphertext, tag, recorded_at) ON oidc_display_snapshots TO brewmdm_app;
