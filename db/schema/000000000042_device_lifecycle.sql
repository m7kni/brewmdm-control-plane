ALTER TABLE device_keys
    ADD COLUMN key_fingerprint bytea GENERATED ALWAYS AS (sha256(public_key)) STORED;

CREATE UNIQUE INDEX device_keys_no_historical_key_reuse
    ON device_keys (device_id, key_fingerprint);

CREATE TABLE device_key_rotation_operations (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    current_key_id uuid NOT NULL,
    new_key_id uuid NOT NULL UNIQUE,
    initiating_session_id uuid NOT NULL,
    proposed_public_key bytea NOT NULL,
    proposed_key_fingerprint bytea NOT NULL,
    initiation_body_digest bytea NOT NULL,
    expected_authority_version bigint NOT NULL CHECK (expected_authority_version > 0),
    expected_generation integer NOT NULL CHECK (expected_generation > 0),
    status text NOT NULL CHECK (status IN ('pending', 'replaced', 'completed', 'expired')),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    replaced_at timestamptz,
    completed_at timestamptz,
    request_fingerprint bytea,
    receipt jsonb,
    replacement_session_id uuid,
    CHECK (expires_at > created_at),
    CHECK ((status = 'replaced') = (replaced_at IS NOT NULL)),
    CHECK ((status = 'completed') = (completed_at IS NOT NULL)),
    CHECK ((status = 'completed') = (request_fingerprint IS NOT NULL)),
    CHECK ((status = 'completed') = (receipt IS NOT NULL)),
    CHECK ((status = 'completed') = (replacement_session_id IS NOT NULL)),
    FOREIGN KEY (device_id, current_key_id) REFERENCES device_keys (device_id, id),
    CONSTRAINT device_key_rotation_operation_initiating_session_fkey
        FOREIGN KEY (device_id, initiating_session_id) REFERENCES device_sessions (device_id, id)
);

CREATE TABLE device_key_rotation_challenges (
    id uuid PRIMARY KEY,
    operation_id uuid NOT NULL REFERENCES device_key_rotation_operations (id),
    proof_kind text NOT NULL CHECK (proof_kind IN ('device-key-rotation-authorize', 'device-key-rotation-possession')),
    challenge bytea NOT NULL,
    challenge_digest bytea NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'replaced', 'consumed', 'expired')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    replaced_at timestamptz,
    consumed_at timestamptz,
    CHECK (expires_at > issued_at),
    CHECK ((status = 'replaced') = (replaced_at IS NOT NULL)),
    CHECK ((status = 'consumed') = (consumed_at IS NOT NULL)),
    UNIQUE (operation_id, proof_kind),
    UNIQUE (operation_id, id)
);

CREATE TABLE device_key_rotation_terminal_replays (
    locator_digest bytea PRIMARY KEY CHECK (octet_length(locator_digest) > 0),
    operation_kind text NOT NULL CHECK (operation_kind = 'key-rotation'),
    operation_id uuid NOT NULL UNIQUE REFERENCES device_key_rotation_operations (id),
    idempotency_digest bytea NOT NULL CHECK (octet_length(idempotency_digest) > 0),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) > 0),
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    state text NOT NULL CHECK (state = 'completed'),
    committed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > committed_at)
);

ALTER TABLE device_sessions
    ALTER COLUMN authentication_challenge_id DROP NOT NULL,
    ADD COLUMN lifecycle_operation_id uuid REFERENCES device_key_rotation_operations (id),
    ADD CONSTRAINT device_sessions_one_issuance_source
        CHECK ((authentication_challenge_id IS NOT NULL) <> (lifecycle_operation_id IS NOT NULL));

ALTER TABLE device_key_rotation_operations
    ADD CONSTRAINT device_key_rotation_replacement_session_fkey
    FOREIGN KEY (device_id, new_key_id, replacement_session_id)
    REFERENCES device_sessions (device_id, key_id, id)
    DEFERRABLE INITIALLY DEFERRED;

REVOKE ALL ON device_key_rotation_operations, device_key_rotation_challenges, device_key_rotation_terminal_replays FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON device_key_rotation_operations, device_key_rotation_challenges TO brewmdm_app;
GRANT SELECT, INSERT ON device_key_rotation_terminal_replays TO brewmdm_app;
