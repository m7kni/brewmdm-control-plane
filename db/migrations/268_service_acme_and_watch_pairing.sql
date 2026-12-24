-- brewmdm-migration: 268
-- from-digest: 744b339a576ffd37bb584c0b16e9f1a6d5ea796ecf96d47e55da2988ba2ab521
-- to-digest: 6f6626753a1d10effe15d8cfaae43c2d2c48690d137791b766018cd2b0099e5a
-- Service ACME shares accounts and nonces with the MDM issuer. Orders bind
-- to a replaceable delivery token digest, never an MDM identity challenge.
CREATE TABLE mdm_service_acme_orders (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    account_id uuid NOT NULL REFERENCES mdm_acme_accounts(id),
    challenge_sha256 bytea NOT NULL CHECK (octet_length(challenge_sha256) = 32),
    identifier_dek_generation bigint NOT NULL CHECK (identifier_dek_generation = 1),
    identifier_aad_version integer NOT NULL CHECK (identifier_aad_version = 1),
    identifier_nonce bytea NOT NULL CHECK (octet_length(identifier_nonce) = 12),
    identifier_ciphertext bytea NOT NULL CHECK (octet_length(identifier_ciphertext) > 0),
    identifier_tag bytea NOT NULL CHECK (octet_length(identifier_tag) = 16),
    authz_id uuid NOT NULL UNIQUE CHECK (authz_id <> '00000000-0000-0000-0000-000000000000'),
    challenge_id uuid NOT NULL UNIQUE CHECK (challenge_id <> '00000000-0000-0000-0000-000000000000'),
    challenge_token text NOT NULL UNIQUE CHECK (octet_length(challenge_token) = 43),
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'ready', 'valid', 'invalid')),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    attested_at timestamptz CHECK (attested_at IS NULL OR isfinite(attested_at)),
    attested_spki_sha256 bytea CHECK (attested_spki_sha256 IS NULL OR octet_length(attested_spki_sha256) = 32),
    attested_serial varchar(127) COLLATE "C" CHECK (attested_serial IS NULL OR attested_serial ~ '^[!-~]+$'),
    attested_udid varchar(255) COLLATE "C" CHECK (attested_udid IS NULL OR attested_udid ~ '^[!-~]+$'),
    attested_sepos_version varchar(64) COLLATE "C" CHECK (attested_sepos_version IS NULL OR attested_sepos_version ~ '^[!-~]+$'),
    attestation_leaf_sha256 bytea CHECK (attestation_leaf_sha256 IS NULL OR octet_length(attestation_leaf_sha256) = 32),
    attestation_root_sha256 bytea CHECK (attestation_root_sha256 IS NULL OR octet_length(attestation_root_sha256) = 32),
    certificate_der bytea CHECK (octet_length(certificate_der) > 0),
    issuer_der bytea CHECK (octet_length(issuer_der) > 0),
    error_type text CHECK (error_type IS NULL OR octet_length(error_type) BETWEEN 1 AND 128),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp() CHECK (isfinite(created_at)),
    CHECK ((status IN ('ready', 'valid')) = (attested_at IS NOT NULL AND attested_spki_sha256 IS NOT NULL AND attested_serial IS NOT NULL AND attestation_leaf_sha256 IS NOT NULL AND attestation_root_sha256 IS NOT NULL)),
    CHECK ((status = 'valid') = (certificate_der IS NOT NULL)),
    CHECK ((status = 'valid') = (issuer_der IS NOT NULL)),
    CHECK ((status = 'invalid') = (error_type IS NOT NULL))
);
CREATE INDEX mdm_service_acme_orders_challenge_idx ON mdm_service_acme_orders (challenge_sha256);
CREATE INDEX mdm_service_acme_orders_account_idx ON mdm_service_acme_orders (account_id);
CREATE UNIQUE INDEX mdm_service_acme_orders_one_valid_per_challenge ON mdm_service_acme_orders (challenge_sha256) WHERE status = 'valid';
REVOKE ALL ON mdm_service_acme_orders FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_service_acme_orders TO brewmdm_app;
GRANT UPDATE (status, attested_at, attested_spki_sha256, attested_serial, attested_udid, attested_sepos_version, attestation_leaf_sha256, attestation_root_sha256, certificate_der, issuer_der, error_type) ON mdm_service_acme_orders TO brewmdm_app;
CREATE TRIGGER mdm_service_acme_orders_forward_state BEFORE UPDATE OF status ON mdm_service_acme_orders
FOR EACH ROW EXECUTE FUNCTION mdm_acme_orders_forward_state();

-- A signed Watch request, an authorised phone and a single profile reservation.
CREATE TABLE mdm_watch_pairings (
    security_sha256 bytea PRIMARY KEY CHECK (octet_length(security_sha256) = 32),
    watch_udid text NOT NULL CHECK (watch_udid <> ''),
    signer_sha256 bytea NOT NULL CHECK (octet_length(signer_sha256) = 32),
    expires_at timestamptz NOT NULL CHECK (isfinite(expires_at)),
    phone_id uuid REFERENCES mdm_enrolments(id) ON DELETE RESTRICT,
    phone_generation uuid,
    pairing_sha256 bytea UNIQUE CHECK (octet_length(pairing_sha256) = 32),
    challenge_sha256 bytea UNIQUE REFERENCES mdm_issued_profile_rights(challenge_sha256) ON DELETE RESTRICT,
    CHECK ((phone_id IS NULL) = (phone_generation IS NULL)),
    CHECK ((phone_id IS NULL) = (pairing_sha256 IS NULL)),
    CHECK (challenge_sha256 IS NULL OR pairing_sha256 IS NOT NULL)
);
CREATE INDEX mdm_watch_pairings_expiry_idx ON mdm_watch_pairings (expires_at) WHERE challenge_sha256 IS NULL;
REVOKE ALL ON mdm_watch_pairings FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_watch_pairings TO brewmdm_app;
GRANT UPDATE (phone_id, phone_generation, pairing_sha256, challenge_sha256) ON mdm_watch_pairings TO brewmdm_app;
