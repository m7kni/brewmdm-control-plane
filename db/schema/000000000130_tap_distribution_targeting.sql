-- Public tap distribution is a typed non-root containment operation. The
-- immutable target snapshot reuses the existing endpoint/key/policy binding;
-- no endpoint credential is selected or persisted by this schema.
ALTER TABLE homebrew_containment_reports
    DROP CONSTRAINT homebrew_containment_reports_operation_check,
    ADD CONSTRAINT homebrew_containment_reports_operation_check
        CHECK (operation IN ('install', 'upgrade', 'uninstall', 'tap-add')),
    DROP CONSTRAINT homebrew_containment_reports_target_kind_check,
    ADD CONSTRAINT homebrew_containment_reports_target_kind_check
        CHECK (target_kind IN ('formula', 'cask', 'tap'));

CREATE TABLE tap_operations (
    id uuid PRIMARY KEY,
    tap_name text NOT NULL CHECK (tap_name <> ''),
    git_remote_url text NOT NULL CHECK (git_remote_url <> ''),
    connection_trust text NOT NULL CHECK (connection_trust = 'https-system-pki-same-origin/v1'),
    credential_handoff text NOT NULL CHECK (credential_handoff = 'none'),
    target_snapshot_digest bytea NOT NULL CHECK (octet_length(target_snapshot_digest) = 32),
    target_snapshot_json bytea NOT NULL CHECK (octet_length(target_snapshot_json) > 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL
);

CREATE TABLE tap_operation_targets (
    operation_id uuid NOT NULL REFERENCES tap_operations (id) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    active_key_id uuid NOT NULL,
    active_key_fingerprint bytea NOT NULL CHECK (octet_length(active_key_fingerprint) > 0),
    authority_version bigint NOT NULL CHECK (authority_version > 0),
    policy_effective_revision bigint NOT NULL CHECK (policy_effective_revision > 0),
    policy_envelope_digest bytea NOT NULL CHECK (octet_length(policy_envelope_digest) = 32),
    state text NOT NULL CHECK (state IN ('queued', 'offered', 'succeeded', 'failed')),
    current_delivery_attempt_id uuid,
    created_at timestamptz NOT NULL,
    terminal_at timestamptz,
    terminal_disposition text,
    PRIMARY KEY (operation_id, endpoint_id),
    FOREIGN KEY (endpoint_id, active_key_id) REFERENCES device_keys (device_id, id),
    FOREIGN KEY (endpoint_id, policy_effective_revision)
        REFERENCES policy_effective_bundles (device_id, effective_revision),
    CHECK ((state IN ('succeeded', 'failed')) = (terminal_at IS NOT NULL)),
    CHECK ((terminal_at IS NULL) = (terminal_disposition IS NULL)),
    CHECK (terminal_disposition IS NULL OR terminal_disposition IN ('succeeded', 'failed')),
    CHECK ((state = 'queued') = (current_delivery_attempt_id IS NULL))
);

-- Offer bytes cannot exist until the additive protocol cut, but reserving the
-- delivery coordinate here keeps a later result from inventing one at ingress.
CREATE TABLE tap_operation_delivery_attempts (
    id uuid PRIMARY KEY,
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    offer_digest bytea NOT NULL CHECK (octet_length(offer_digest) = 32),
    offer_json bytea NOT NULL CHECK (octet_length(offer_json) > 0),
    state text NOT NULL CHECK (state IN ('offered', 'completed')),
    offered_at timestamptz NOT NULL,
    completed_at timestamptz,
    UNIQUE (id, operation_id, endpoint_id),
    UNIQUE (id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (operation_id, endpoint_id)
        REFERENCES tap_operation_targets (operation_id, endpoint_id),
    CHECK ((state = 'completed') = (completed_at IS NOT NULL))
);

ALTER TABLE tap_operation_targets
    ADD CONSTRAINT tap_operation_targets_current_attempt_fkey
    FOREIGN KEY (current_delivery_attempt_id, operation_id, endpoint_id)
    REFERENCES tap_operation_delivery_attempts (id, operation_id, endpoint_id);

-- Group provenance is descriptive only. Delivery uses tap_operation_targets
-- and never re-resolves a moving group revision.
CREATE TABLE tap_operation_group_provenance (
    operation_id uuid PRIMARY KEY REFERENCES tap_operations (id) ON DELETE CASCADE,
    group_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    name_snapshot text NOT NULL CHECK (name_snapshot <> ''),
    membership_digest bytea NOT NULL CHECK (octet_length(membership_digest) = 32),
    membership_count bigint NOT NULL CHECK (membership_count > 0),
    FOREIGN KEY (group_id, revision)
        REFERENCES device_group_revisions (group_id, revision)
);

CREATE TABLE tap_operation_create_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    operation_id uuid NOT NULL UNIQUE REFERENCES tap_operations (id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL
);

CREATE INDEX tap_operation_targets_endpoint_state_idx
    ON tap_operation_targets (endpoint_id, state, operation_id);

REVOKE ALL ON tap_operations, tap_operation_targets, tap_operation_delivery_attempts,
    tap_operation_group_provenance, tap_operation_create_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON tap_operations, tap_operation_group_provenance,
    tap_operation_create_receipts TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (state, current_delivery_attempt_id, terminal_at, terminal_disposition)
    ON tap_operation_targets TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (state, completed_at)
    ON tap_operation_delivery_attempts TO brewmdm_app;
