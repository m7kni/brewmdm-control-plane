CREATE TABLE device_enrollment_claims (
    id uuid PRIMARY KEY,
    reserved_device_id uuid NOT NULL UNIQUE,
    reserved_key_id uuid NOT NULL UNIQUE,
    secret_digest bytea NOT NULL CHECK (octet_length(secret_digest) > 0),
    locator_digest bytea NOT NULL CHECK (octet_length(locator_digest) > 0),
    public_key bytea NOT NULL CHECK (octet_length(public_key) > 0),
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) > 0),
    proposed_name text NOT NULL CHECK (length(proposed_name) > 0),
    proposed_placement text,
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    device_identity_custody text NOT NULL CHECK (device_identity_custody = 'system-keychain-root-helper/v1'),
    proposed_device_authority_version bigint NOT NULL DEFAULT 1 CHECK (proposed_device_authority_version > 0),
    status text NOT NULL CHECK (status IN ('pending', 'proof_verified', 'approved', 'consumed', 'rejected', 'expired')),
    key_possession_verified_at timestamptz,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CHECK (expires_at > created_at),
    UNIQUE (id, reserved_device_id, reserved_key_id)
);

CREATE TABLE device_authentication_challenges (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL,
    key_id uuid NOT NULL,
    challenge_digest bytea NOT NULL CHECK (octet_length(challenge_digest) > 0),
    body_digest bytea NOT NULL CHECK (octet_length(body_digest) > 0),
    reader_capabilities text[] NOT NULL DEFAULT ARRAY[]::text[]
        CHECK (reader_capabilities = ARRAY[]::text[] OR reader_capabilities = ARRAY['upgrade-safety-reader/v1']::text[]),
    purpose text NOT NULL CHECK (purpose IN ('preapproval', 'claim-consumption', 'device-session')),
    status text NOT NULL CHECK (status IN ('pending', 'consumed', 'failed', 'replaced', 'expired')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    CHECK (expires_at > issued_at)
);

ALTER TABLE device_authentication_challenges
    ADD CONSTRAINT device_authentication_challenges_identity_key UNIQUE (device_id, key_id, id);

CREATE TABLE device_enrollment_approvals (
    receipt_id uuid NOT NULL UNIQUE,
    claim_id uuid PRIMARY KEY REFERENCES device_enrollment_claims (id),
    owner_user_id uuid NOT NULL,
    decision text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    decided_at timestamptz NOT NULL,
    idempotency_digest bytea NOT NULL CHECK (octet_length(idempotency_digest) > 0),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) > 0),
    UNIQUE (idempotency_digest)
);

CREATE TABLE device_authority_admission (
    key_digest bytea PRIMARY KEY CHECK (octet_length(key_digest) > 0),
    key_kind text NOT NULL CHECK (key_kind IN ('pre-resolution', 'post-resolution')),
    failures integer NOT NULL DEFAULT 0 CHECK (failures >= 0),
    window_started_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > window_started_at)
);

CREATE TABLE device_authority_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) > 0),
    operation text NOT NULL CHECK (operation IN ('claim-consumption', 'device-session', 'key-rotation')),
    claim_id uuid REFERENCES device_enrollment_claims (id),
    device_id uuid NOT NULL,
    key_id uuid NOT NULL,
    session_id uuid,
    device_authority_version bigint CHECK (device_authority_version > 0),
    expected_policy_key_epoch bigint CHECK (expected_policy_key_epoch > 0),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) > 0),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    created_at timestamptz NOT NULL,
    CHECK ((operation = 'claim-consumption') = (claim_id IS NOT NULL)),
    CHECK ((operation = 'claim-consumption') = (device_authority_version IS NOT NULL)),
    CHECK ((operation = 'claim-consumption') = (expected_policy_key_epoch IS NOT NULL)),
    CHECK (operation NOT IN ('claim-consumption', 'device-session') OR session_id IS NOT NULL),
    FOREIGN KEY (claim_id, device_id, key_id)
        REFERENCES device_enrollment_claims (id, reserved_device_id, reserved_key_id)
);

CREATE UNIQUE INDEX device_authentication_challenges_one_active_key
    ON device_authentication_challenges (device_id, key_id)
    WHERE status = 'pending';

CREATE TABLE managed_endpoints (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(name) > 0),
    placement text,
    endpoint_update_variant text NOT NULL CHECK (endpoint_update_variant IN ('test', 'production')),
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    UNIQUE (id, endpoint_update_variant)
);

CREATE TABLE device_keys (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    generation integer NOT NULL CHECK (generation > 0),
    public_key bytea NOT NULL CHECK (octet_length(public_key) > 0),
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    created_at timestamptz NOT NULL,
    revoked_at timestamptz,
    UNIQUE (device_id, generation),
    UNIQUE (device_id, id)
);

CREATE UNIQUE INDEX device_keys_one_active_key ON device_keys (device_id) WHERE status = 'active';

CREATE TABLE device_sessions (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    key_id uuid NOT NULL,
    authentication_challenge_id uuid NOT NULL,
    reader_capabilities text[] NOT NULL DEFAULT ARRAY[]::text[]
        CHECK (reader_capabilities = ARRAY[]::text[] OR reader_capabilities = ARRAY['upgrade-safety-reader/v1']::text[]),
    token_digest bytea NOT NULL UNIQUE CHECK (octet_length(token_digest) > 0),
    status text NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
    created_at timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL,
    idle_expires_at timestamptz NOT NULL,
    absolute_expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    CHECK (idle_expires_at <= absolute_expires_at),
    UNIQUE (device_id, id),
    UNIQUE (device_id, key_id, id),
    UNIQUE (authentication_challenge_id),
    FOREIGN KEY (device_id, key_id) REFERENCES device_keys (device_id, id),
    FOREIGN KEY (device_id, key_id, authentication_challenge_id)
        REFERENCES device_authentication_challenges (device_id, key_id, id)
);

ALTER TABLE device_authority_receipts
    ADD CONSTRAINT device_authority_receipts_session_hierarchy_fkey
    FOREIGN KEY (device_id, key_id, session_id)
    REFERENCES device_sessions (device_id, key_id, id);

REVOKE ALL ON device_enrollment_claims, device_authentication_challenges, device_enrollment_approvals, device_authority_admission, device_authority_receipts, managed_endpoints, device_keys, device_sessions FROM PUBLIC;
GRANT SELECT, INSERT ON device_enrollment_claims TO brewmdm_app;
GRANT UPDATE (secret_digest, locator_digest, public_key, key_fingerprint, proposed_name,
    proposed_placement, status, key_possession_verified_at, created_at, expires_at, consumed_at)
    ON device_enrollment_claims TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON device_authentication_challenges, device_keys, device_sessions TO brewmdm_app;
GRANT SELECT, INSERT ON managed_endpoints TO brewmdm_app;
GRANT UPDATE (status, revoked_at) ON managed_endpoints TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON device_enrollment_approvals, device_authority_admission, device_authority_receipts TO brewmdm_app;
