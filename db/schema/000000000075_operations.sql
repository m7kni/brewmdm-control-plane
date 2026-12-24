-- Wave 3 command state. PostgreSQL supplies immutable relationships, row locks,
-- and authoritative time; Go owns authority and transition decisions.
CREATE TABLE operations (
    id uuid PRIMARY KEY,
    creator_kind text NOT NULL CHECK (creator_kind IN ('console-user', 'device-self-service')),
    creator_user_id uuid REFERENCES users (id),
    creator_device_id uuid REFERENCES managed_endpoints (id),
    requester_local_uid bigint,
    requester_audit_session_id bigint,
    command_kind text NOT NULL CHECK (command_kind IN (
        'homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall'
    )),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    target_snapshot_digest bytea NOT NULL,
    target_snapshot_json bytea NOT NULL,
    request_digest bytea NOT NULL UNIQUE,
    request_json bytea NOT NULL,
    protocol_version bigint NOT NULL CHECK (protocol_version > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    CHECK (expires_at > created_at),
    CHECK (
        (creator_kind = 'console-user'
            AND creator_user_id IS NOT NULL
            AND creator_device_id IS NULL
            AND requester_local_uid IS NULL
            AND requester_audit_session_id IS NULL)
        OR
        (creator_kind = 'device-self-service'
            AND creator_user_id IS NULL
            AND creator_device_id IS NOT NULL
            AND requester_local_uid IS NOT NULL
            AND requester_audit_session_id IS NOT NULL)
    ),
    CHECK (
        (command_kind IN ('homebrew-install', 'homebrew-upgrade') AND package_kind = 'formula')
        OR command_kind = 'homebrew-uninstall'
    )
);

ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_actor_device_id_fkey
    FOREIGN KEY (actor_device_id) REFERENCES managed_endpoints (id);

CREATE TABLE operation_create_receipts (
    idempotency_digest bytea PRIMARY KEY,
    request_fingerprint bytea NOT NULL,
    operation_id uuid NOT NULL UNIQUE REFERENCES operations (id),
    created_at timestamptz NOT NULL
);

CREATE TABLE operation_cancel_receipts (
    idempotency_digest bytea PRIMARY KEY,
    request_fingerprint bytea NOT NULL,
    operation_id uuid NOT NULL REFERENCES operations (id),
    cancelled_at timestamptz NOT NULL
);

CREATE TABLE operation_targets (
    operation_id uuid NOT NULL REFERENCES operations (id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    active_key_id uuid NOT NULL,
    active_key_fingerprint bytea NOT NULL,
    authority_version bigint NOT NULL CHECK (authority_version > 0),
    policy_effective_revision bigint NOT NULL CHECK (policy_effective_revision >= 0),
    policy_envelope_digest bytea NOT NULL,
    state text NOT NULL CHECK (state IN (
        'queued', 'offered', 'acknowledged', 'running', 'cancelled', 'expired',
        'succeeded', 'failed', 'target-authority-revoked'
    )),
    next_eligible_at timestamptz NOT NULL,
    current_delivery_attempt_id uuid,
    created_at timestamptz NOT NULL,
    terminal_at timestamptz,
    terminal_disposition text,
    PRIMARY KEY (operation_id, endpoint_id),
    UNIQUE (operation_id, endpoint_id, active_key_id),
    FOREIGN KEY (endpoint_id, active_key_id) REFERENCES device_keys (device_id, id),
    CHECK (
        (state IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked'))
        = (terminal_at IS NOT NULL)
    ),
    CHECK ((terminal_at IS NULL) = (terminal_disposition IS NULL)),
    CHECK (
        (state = 'queued' AND current_delivery_attempt_id IS NULL)
        OR (state IN ('offered', 'acknowledged', 'running') AND current_delivery_attempt_id IS NOT NULL)
        OR state IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
    )
);

CREATE TABLE operation_delivery_attempts (
    id uuid PRIMARY KEY,
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    attempt_number bigint NOT NULL CHECK (attempt_number > 0),
    offer_digest bytea NOT NULL,
    offer_json bytea NOT NULL,
    state text NOT NULL CHECK (state IN (
        'offered', 'acknowledged', 'running', 'lease-lost', 'cancelled', 'expired',
        'completed', 'dead-lettered', 'target-authority-revoked'
    )),
    offered_at timestamptz NOT NULL,
    lease_expires_at timestamptz NOT NULL,
    terminal_at timestamptz,
    terminal_disposition text,
    UNIQUE (operation_id, endpoint_id, attempt_number),
    UNIQUE (id, operation_id, endpoint_id),
    UNIQUE (id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (operation_id, endpoint_id)
        REFERENCES operation_targets (operation_id, endpoint_id),
    CHECK (lease_expires_at > offered_at),
    CHECK (
        (state IN ('lease-lost', 'cancelled', 'expired', 'completed', 'dead-lettered', 'target-authority-revoked'))
        = (terminal_at IS NOT NULL)
    ),
    CHECK ((terminal_at IS NULL) = (terminal_disposition IS NULL))
);

CREATE TABLE operation_acknowledgements (
    delivery_attempt_id uuid PRIMARY KEY,
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    request_digest bytea NOT NULL,
    request_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    journal_digest bytea NOT NULL,
    acknowledged_at timestamptz NOT NULL,
    UNIQUE (delivery_attempt_id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest)
);

CREATE TABLE operation_starts (
    delivery_attempt_id uuid PRIMARY KEY,
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    request_digest bytea NOT NULL,
    request_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    pre_state_digest bytea NOT NULL,
    policy_effective_revision bigint NOT NULL CHECK (policy_effective_revision >= 0),
    policy_envelope_digest bytea NOT NULL,
    started_at timestamptz NOT NULL,
    UNIQUE (delivery_attempt_id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_acknowledgements (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
);

ALTER TABLE operation_targets
    ADD CONSTRAINT operation_targets_current_attempt_fkey
    FOREIGN KEY (current_delivery_attempt_id, operation_id, endpoint_id)
    REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id);

CREATE TABLE operation_output_chunks (
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    ordinal bigint NOT NULL CHECK (ordinal >= 0),
    payload_digest bytea NOT NULL,
    payload bytea NOT NULL,
    chunk_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id, endpoint_id, ordinal),
    UNIQUE (operation_id, endpoint_id, delivery_attempt_id, ordinal),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_starts (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
);

CREATE TABLE operation_output_manifests (
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    manifest_digest bytea NOT NULL,
    manifest_json bytea NOT NULL,
    chunk_digests jsonb NOT NULL CHECK (jsonb_typeof(chunk_digests) = 'array'),
    aggregate_payload_digest bytea NOT NULL,
    chunk_count bigint NOT NULL CHECK (chunk_count >= 0),
    redacted_bytes bigint NOT NULL CHECK (redacted_bytes >= 0),
    capture_disposition text NOT NULL CHECK (capture_disposition IN ('captured', 'not-captured', 'truncated')),
    truncated boolean NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id, endpoint_id),
    UNIQUE (operation_id, endpoint_id, manifest_digest),
    -- A manifest normally follows a durable start, but a verified prelaunch
    -- containment denial has no start evidence to fabricate. The command
    -- transition is responsible for admitting that narrow no-launch path.
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
		REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest),
    CHECK (chunk_count = jsonb_array_length(chunk_digests)),
    CHECK ((capture_disposition = 'truncated') = truncated),
    CHECK (capture_disposition <> 'not-captured' OR (chunk_digests = '[]'::jsonb AND chunk_count = 0 AND redacted_bytes = 0 AND NOT truncated))
);

ALTER TABLE homebrew_containment_reports
    ADD CONSTRAINT homebrew_containment_reports_operation_digest_key
    UNIQUE (device_id, execution_id, request_digest);

CREATE TABLE operation_result_receipts (
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    result_digest bytea NOT NULL,
    result_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    journal_digest bytea NOT NULL,
    post_state_digest bytea,
    manifest_digest bytea NOT NULL,
    containment_report_digest bytea NOT NULL,
    terminal_state text NOT NULL CHECK (terminal_state IN ('succeeded', 'failed')),
    terminal_disposition text NOT NULL CHECK (terminal_disposition <> ''),
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id, endpoint_id),
    UNIQUE (operation_id, endpoint_id, result_digest),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest),
    FOREIGN KEY (operation_id, endpoint_id, manifest_digest)
        REFERENCES operation_output_manifests (operation_id, endpoint_id, manifest_digest),
    FOREIGN KEY (endpoint_id, operation_id, containment_report_digest)
        REFERENCES homebrew_containment_reports (device_id, execution_id, request_digest)
);

-- Agent-declared failure is distinct from a containment result. Keep the
-- canonical request and receipt together with their request digest so an
-- exact replay survives target terminalization without manufacturing an ack,
-- start, report, or result.
CREATE TABLE operation_failure_receipts (
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    failure_digest bytea NOT NULL,
    failure_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    journal_digest bytea NOT NULL,
    stage text NOT NULL CHECK (stage IN ('prelaunch', 'post-start')),
    failure_reason text NOT NULL CHECK (
        (stage = 'prelaunch' AND failure_reason IN (
            'target-authority-changed', 'policy-refresh-unavailable',
            'policy-changed', 'authoritative-state-unavailable'
        ))
        OR
        (stage = 'post-start' AND failure_reason IN (
            'target-authority-changed', 'policy-changed',
            'authoritative-state-unavailable',
            'report-construction-or-reservation-unavailable'
        ))
    ),
    failed_at bigint NOT NULL CHECK (failed_at >= 0),
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id, endpoint_id),
    UNIQUE (operation_id, endpoint_id, failure_digest),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id, offer_digest)
        REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id, offer_digest)
);

CREATE TABLE operation_dead_letters (
    operation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    disposition text NOT NULL CHECK (disposition = 'attempts-exhausted'),
    failure_digest bytea NOT NULL,
    created_at timestamptz NOT NULL,
    PRIMARY KEY (operation_id, endpoint_id),
    FOREIGN KEY (delivery_attempt_id, operation_id, endpoint_id)
        REFERENCES operation_delivery_attempts (id, operation_id, endpoint_id)
);

CREATE INDEX operation_targets_dispatch_idx
    ON operation_targets (endpoint_id, next_eligible_at, operation_id)
    WHERE state = 'queued';
CREATE INDEX operation_targets_endpoint_state_idx
    ON operation_targets (endpoint_id, state, operation_id);
CREATE INDEX operation_attempts_reclaim_idx
    ON operation_delivery_attempts (lease_expires_at, operation_id, endpoint_id)
    WHERE state IN ('offered', 'acknowledged');

REVOKE ALL ON operations, operation_create_receipts, operation_cancel_receipts,
    operation_targets, operation_delivery_attempts, operation_acknowledgements,
    operation_starts, operation_output_chunks,
    operation_output_manifests, operation_result_receipts, operation_failure_receipts,
    operation_dead_letters FROM PUBLIC;
GRANT SELECT, INSERT ON operations, operation_create_receipts, operation_cancel_receipts,
    operation_acknowledgements, operation_starts, operation_output_chunks,
    operation_output_manifests, operation_result_receipts, operation_failure_receipts,
    operation_dead_letters TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (
    state, next_eligible_at, current_delivery_attempt_id, terminal_at, terminal_disposition
) ON operation_targets TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (
    state, terminal_at, terminal_disposition
) ON operation_delivery_attempts TO brewmdm_app;
