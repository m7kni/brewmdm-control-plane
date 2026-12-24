-- A marker makes this deliberately non-production bootstrap persistent: it
-- cannot be silently removed or reclassified as native bootstrap state.
CREATE TABLE nonproduction_oidc_seed (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    connection_id uuid NOT NULL UNIQUE REFERENCES oidc_connections(id),
    identity_id uuid NOT NULL UNIQUE REFERENCES oidc_identities(id),
    owner_user_id uuid NOT NULL UNIQUE REFERENCES users(id),
    connection_digest bytea NOT NULL CHECK (octet_length(connection_digest) = 32),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON nonproduction_oidc_seed FROM PUBLIC;
GRANT SELECT, INSERT ON nonproduction_oidc_seed TO brewmdm_app;
