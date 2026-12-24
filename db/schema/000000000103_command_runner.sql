-- Read-only command invocations are intentionally separate from package
-- mutation operations: their result has no containment or post-state evidence.
CREATE TABLE command_invocations (
    id uuid PRIMARY KEY,
    actor_user_id uuid NOT NULL REFERENCES users(id),
    subcommand text NOT NULL CHECK (subcommand IN ('config','doctor','info','leaves','list','outdated','search','services','deps','uses')),
    target_snapshot_json jsonb NOT NULL CHECK (jsonb_typeof(target_snapshot_json) = 'object'),
    request_digest bytea NOT NULL,
    request_json jsonb NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE command_results (
    invocation_id uuid NOT NULL REFERENCES command_invocations(id) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints(id),
    delivery_attempt_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    journal_digest bytea NOT NULL,
    exit_status bigint NOT NULL CHECK (exit_status >= 0),
    target_state text NOT NULL CHECK (target_state IN ('succeeded','failed')),
    output_manifest_json jsonb NOT NULL,
    output_manifest_digest text NOT NULL,
    output_truncated boolean NOT NULL,
    result_digest bytea NOT NULL,
    result_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    redacted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    completed_at timestamptz NOT NULL,
    PRIMARY KEY (invocation_id, endpoint_id)
);
CREATE TABLE command_targets (
    invocation_id uuid NOT NULL REFERENCES command_invocations(id) ON DELETE CASCADE,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints(id),
    state text NOT NULL CHECK (state IN ('queued','offered','succeeded','failed')),
    current_delivery_attempt_id uuid,
    PRIMARY KEY (invocation_id, endpoint_id)
);
CREATE TABLE command_delivery_attempts (
    id uuid PRIMARY KEY,
    invocation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    offer_digest bytea NOT NULL,
    offer_json bytea NOT NULL,
    state text NOT NULL CHECK (state IN ('offered','completed')),
    journal_digest bytea,
    lease_expires_at timestamptz NOT NULL,
    offered_at timestamptz NOT NULL,
    FOREIGN KEY (invocation_id, endpoint_id) REFERENCES command_targets(invocation_id, endpoint_id)
);
ALTER TABLE command_results ADD FOREIGN KEY (delivery_attempt_id) REFERENCES command_delivery_attempts(id) ON DELETE CASCADE;
CREATE TABLE command_output_chunks (
    invocation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL REFERENCES command_delivery_attempts(id) ON DELETE CASCADE,
    offer_digest bytea NOT NULL,
    ordinal bigint NOT NULL CHECK (ordinal >= 0),
    payload_digest bytea NOT NULL,
    payload bytea NOT NULL,
    chunk_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (invocation_id, endpoint_id, ordinal),
    FOREIGN KEY (invocation_id, endpoint_id) REFERENCES command_targets(invocation_id, endpoint_id)
);
CREATE TABLE command_failure_receipts (
    invocation_id uuid NOT NULL,
    endpoint_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL REFERENCES command_delivery_attempts(id) ON DELETE CASCADE,
    offer_digest bytea NOT NULL,
    journal_digest bytea NOT NULL,
    failure_digest bytea NOT NULL,
    failure_json bytea NOT NULL,
    receipt_json bytea NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (invocation_id, endpoint_id),
    FOREIGN KEY (invocation_id, endpoint_id) REFERENCES command_targets(invocation_id, endpoint_id)
);
CREATE INDEX command_results_completed_at_idx ON command_results(completed_at);
GRANT SELECT, INSERT, UPDATE ON command_invocations, command_results, command_targets, command_delivery_attempts, command_output_chunks, command_failure_receipts TO brewmdm_app;
GRANT DELETE ON command_results, command_output_chunks, command_failure_receipts TO brewmdm_app;
