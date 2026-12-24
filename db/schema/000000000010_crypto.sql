CREATE TABLE instance_dek_envelopes (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    instance_id uuid NOT NULL UNIQUE REFERENCES brewmdm_instance_identity (instance_id),
    dek_generation integer NOT NULL CHECK (dek_generation = 1),
    envelope_revision bigint NOT NULL CHECK (envelope_revision > 0),
    wrapping_key_version integer NOT NULL CHECK (wrapping_key_version > 0),
    aad_version smallint NOT NULL CHECK (aad_version = 1),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = 32),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    replaced_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON instance_dek_envelopes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON instance_dek_envelopes TO brewmdm_app;
