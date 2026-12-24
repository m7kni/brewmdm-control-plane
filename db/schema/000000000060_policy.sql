CREATE TABLE policy_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    current_baseline_revision bigint NOT NULL DEFAULT 0 CHECK (current_baseline_revision >= 0),
    active_signing_epoch bigint NOT NULL DEFAULT 0 CHECK (active_signing_epoch >= 0)
);

INSERT INTO policy_state (singleton) VALUES (true);

CREATE TABLE policy_signing_roots (
    epoch bigint PRIMARY KEY CHECK (epoch > 0),
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity (instance_id),
    public_key bytea NOT NULL CHECK (octet_length(public_key) = 65),
    public_key_fingerprint bytea NOT NULL UNIQUE CHECK (octet_length(public_key_fingerprint) = 32),
    wrapping_key_version bigint NOT NULL CHECK (wrapping_key_version > 0),
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) = 32),
    tag bytea NOT NULL CHECK (octet_length(tag) = 16),
    state text NOT NULL CHECK (state IN ('active', 'retired')),
    created_at timestamptz NOT NULL,
    retired_at timestamptz,
    CHECK ((state = 'retired') = (retired_at IS NOT NULL))
);

CREATE UNIQUE INDEX policy_signing_roots_one_active
    ON policy_signing_roots ((state))
    WHERE state = 'active';

CREATE TABLE policy_baselines (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL UNIQUE CHECK (revision > 0),
    activated_by_owner_user_id uuid NOT NULL,
    activated_at timestamptz NOT NULL,
    signing_epoch bigint NOT NULL REFERENCES policy_signing_roots (epoch),
    canonical_payload bytea NOT NULL CHECK (octet_length(canonical_payload) > 0),
    canonical_payload_digest bytea NOT NULL CHECK (octet_length(canonical_payload_digest) = 32),
    UNIQUE (revision, id)
);

CREATE TABLE policy_activation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    policy_id uuid NOT NULL REFERENCES policy_baselines (id),
    revision bigint NOT NULL,
    activated_by_owner_user_id uuid NOT NULL,
    activated_at timestamptz NOT NULL,
    CHECK (revision > 0),
    FOREIGN KEY (revision, policy_id) REFERENCES policy_baselines (revision, id)
);

CREATE TABLE policy_bootstrap_entitlements (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    key_id uuid NOT NULL,
    enrollment_session_id uuid NOT NULL,
    key_fingerprint bytea NOT NULL CHECK (octet_length(key_fingerprint) = 32),
    device_authority_version bigint NOT NULL CHECK (device_authority_version > 0),
    expected_policy_key_epoch bigint NOT NULL REFERENCES policy_signing_roots (epoch),
    canonical_origin text NOT NULL CHECK (canonical_origin <> ''),
    created_at timestamptz NOT NULL,
    policy_epoch bigint REFERENCES policy_signing_roots (epoch),
    bootstrap_transport bytea,
    bootstrap_digest bytea CHECK (bootstrap_digest IS NULL OR octet_length(bootstrap_digest) = 32),
    issued_at timestamptz,
    FOREIGN KEY (device_id, key_id) REFERENCES device_keys (device_id, id),
    FOREIGN KEY (device_id, key_id, enrollment_session_id)
        REFERENCES device_sessions (device_id, key_id, id),
    CHECK (
        (policy_epoch IS NULL AND bootstrap_transport IS NULL AND bootstrap_digest IS NULL AND issued_at IS NULL)
        OR
        (policy_epoch IS NOT NULL AND bootstrap_transport IS NOT NULL AND octet_length(bootstrap_transport) > 0
            AND bootstrap_digest IS NOT NULL AND issued_at IS NOT NULL)
    )
);

CREATE TABLE policy_device_heads (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    highest_effective_revision bigint NOT NULL DEFAULT 0 CHECK (highest_effective_revision >= 0)
);

CREATE TABLE policy_effective_bundles (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    baseline_revision bigint NOT NULL REFERENCES policy_baselines (revision),
    signing_epoch bigint NOT NULL REFERENCES policy_signing_roots (epoch),
    issued_at timestamptz NOT NULL,
    canonical_payload_digest bytea NOT NULL CHECK (octet_length(canonical_payload_digest) = 32),
    authenticated_envelope_digest bytea NOT NULL CHECK (octet_length(authenticated_envelope_digest) = 32),
    transport bytea NOT NULL CHECK (octet_length(transport) > 0),
    transport_digest bytea NOT NULL CHECK (octet_length(transport_digest) = 32),
    PRIMARY KEY (device_id, effective_revision)
);

REVOKE ALL ON policy_state, policy_signing_roots, policy_baselines, policy_activation_receipts,
    policy_bootstrap_entitlements, policy_device_heads, policy_effective_bundles FROM PUBLIC;

GRANT SELECT ON policy_state TO brewmdm_app;
GRANT UPDATE (current_baseline_revision, active_signing_epoch) ON policy_state TO brewmdm_app;
GRANT SELECT, INSERT ON policy_signing_roots TO brewmdm_app;
GRANT UPDATE (wrapping_key_version, nonce, ciphertext, tag, state, retired_at) ON policy_signing_roots TO brewmdm_app;
GRANT SELECT, INSERT ON policy_baselines, policy_activation_receipts, policy_effective_bundles TO brewmdm_app;
GRANT SELECT, INSERT ON policy_bootstrap_entitlements TO brewmdm_app;
GRANT UPDATE (policy_epoch, bootstrap_transport, bootstrap_digest, issued_at) ON policy_bootstrap_entitlements TO brewmdm_app;
GRANT SELECT, INSERT ON policy_device_heads TO brewmdm_app;
GRANT UPDATE (highest_effective_revision) ON policy_device_heads TO brewmdm_app;
