-- Raw profiles retain the accepted XML bytes exactly. Attached CMS is rejected
-- before this table is reached, so no signer, trust or quarantine state exists.
CREATE TABLE mdm_profiles (
    id uuid PRIMARY KEY,
    profile_identifier varchar(1024) NOT NULL CHECK (length(profile_identifier) > 0),
    profile_uuid uuid NOT NULL,
    display_name text NOT NULL DEFAULT '',
    raw_profile bytea NOT NULL CHECK (octet_length(raw_profile) > 0),
    raw_sha256 bytea NOT NULL CHECK (octet_length(raw_sha256) = 32),
    payload_types text[] NOT NULL CHECK (cardinality(payload_types) > 0),
    source text NOT NULL CHECK (source = 'raw_upload'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX mdm_profiles_raw_sha256_idx ON mdm_profiles (raw_sha256);

-- This is a delivery request projection. Device-reported installed-profile
-- facts need a protocol cut and are intentionally not inferred from a queue
-- acknowledgement.
CREATE TABLE mdm_profile_deliveries (
    id uuid PRIMARY KEY,
    profile_id uuid NOT NULL REFERENCES mdm_profiles(id) ON DELETE RESTRICT,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    command_uuid varchar(255) NOT NULL UNIQUE CHECK (length(command_uuid) > 0),
    source text NOT NULL CHECK (source = 'raw_upload'),
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (profile_id, enrolment_id, command_uuid)
);

CREATE INDEX mdm_profile_deliveries_enrolment_idx
    ON mdm_profile_deliveries (enrolment_id, requested_at DESC);

-- Receipts bind a caller-supplied idempotency key to one exact enrolment and
-- byte-exact profile request. The key is stored only as a domain-separated
-- SHA-256 digest.
CREATE TABLE mdm_profile_delivery_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    delivery_id uuid NOT NULL UNIQUE REFERENCES mdm_profile_deliveries(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON mdm_profiles, mdm_profile_deliveries, mdm_profile_delivery_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_profiles, mdm_profile_deliveries, mdm_profile_delivery_receipts TO brewmdm_app;
