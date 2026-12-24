-- One-off UTC operation windows freeze endpoint identities at scheduling time
-- and resolve current device keys and effective policy only at materialization.
CREATE TABLE operation_schedules (
    id uuid PRIMARY KEY,
    creator_user_id uuid NOT NULL REFERENCES users (id),
    command_kind text NOT NULL CHECK (command_kind IN ('homebrew-install', 'homebrew-upgrade', 'homebrew-uninstall')),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('pending', 'materialized', 'failed', 'cancelled', 'expired')),
    operation_id uuid,
    terminal_reason text CHECK (terminal_reason IN ('creator-authority-unavailable', 'materialization-conflict', 'window-expired', 'cancelled')),
    created_at timestamptz NOT NULL,
    terminal_at timestamptz,
    CHECK (not_after > not_before),
    CHECK ((state = 'pending') = (terminal_at IS NULL)),
    CHECK ((state = 'materialized') = (operation_id IS NOT NULL)),
    CHECK ((state IN ('failed', 'cancelled', 'expired')) = (terminal_reason IS NOT NULL))
);

CREATE TABLE operation_schedule_targets (
    schedule_id uuid NOT NULL REFERENCES operation_schedules (id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    PRIMARY KEY (schedule_id, endpoint_id)
);

CREATE TABLE operation_schedule_group_provenance (
    schedule_id uuid PRIMARY KEY REFERENCES operation_schedules (id),
    group_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    name_snapshot text NOT NULL CHECK (length(name_snapshot) > 0),
    membership_digest bytea NOT NULL CHECK (octet_length(membership_digest) = 32),
    FOREIGN KEY (group_id, revision) REFERENCES device_group_revisions (group_id, revision)
);

CREATE TABLE operation_schedule_create_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    schedule_id uuid NOT NULL UNIQUE REFERENCES operation_schedules (id),
    created_at timestamptz NOT NULL
);

CREATE TABLE operation_schedule_cancel_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    schedule_id uuid NOT NULL REFERENCES operation_schedules (id),
    cancelled_at timestamptz NOT NULL
);

CREATE TABLE operation_schedule_materialization_receipts (
    schedule_id uuid PRIMARY KEY REFERENCES operation_schedules (id),
    outcome text NOT NULL CHECK (outcome IN ('materialized', 'failed', 'expired')),
    operation_id uuid,
    reason text CHECK (reason IN ('creator-authority-unavailable', 'materialization-conflict', 'window-expired')),
    recorded_at timestamptz NOT NULL,
    CHECK ((outcome = 'materialized') = (operation_id IS NOT NULL)),
    CHECK ((outcome = 'materialized') = (reason IS NULL))
);

CREATE INDEX operation_schedules_due_idx ON operation_schedules (not_before, id) WHERE state = 'pending';
CREATE INDEX operation_schedule_targets_endpoint_idx ON operation_schedule_targets (endpoint_id, schedule_id);

REVOKE ALL ON operation_schedules, operation_schedule_targets, operation_schedule_group_provenance,
    operation_schedule_create_receipts, operation_schedule_cancel_receipts, operation_schedule_materialization_receipts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (state, operation_id, terminal_reason, terminal_at) ON operation_schedules TO brewmdm_app;
GRANT SELECT, INSERT ON operation_schedule_targets, operation_schedule_group_provenance,
    operation_schedule_create_receipts, operation_schedule_cancel_receipts, operation_schedule_materialization_receipts TO brewmdm_app;
