-- Aggregate telemetry is retained per endpoint/window. It deliberately stores
-- no argument text or raw invocation payloads.
CREATE TABLE command_analytics_windows (
    device_id uuid NOT NULL REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    window_started_at timestamptz NOT NULL,
    window_ended_at timestamptz NOT NULL CHECK (window_ended_at > window_started_at),
    truncated boolean NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, window_started_at, window_ended_at)
);

CREATE TABLE command_analytics_counters (
    device_id uuid NOT NULL,
    window_started_at timestamptz NOT NULL,
    window_ended_at timestamptz NOT NULL,
    subcommand text NOT NULL,
    argument_shape text NOT NULL,
    invocation_count bigint NOT NULL CHECK (invocation_count > 0),
    last_run_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, window_started_at, window_ended_at, subcommand, argument_shape),
    FOREIGN KEY (device_id, window_started_at, window_ended_at)
        REFERENCES command_analytics_windows(device_id, window_started_at, window_ended_at)
        ON DELETE CASCADE
);

CREATE INDEX command_analytics_windows_retention_candidates_idx
    ON command_analytics_windows (window_ended_at, device_id);

REVOKE ALL ON command_analytics_windows, command_analytics_counters FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON command_analytics_windows, command_analytics_counters TO brewmdm_app;

ALTER TABLE retention_maintenance_receipts
    DROP CONSTRAINT retention_maintenance_receipts_retention_class_check;
ALTER TABLE retention_maintenance_receipts
    ADD CONSTRAINT retention_maintenance_receipts_retention_class_check CHECK (retention_class IN (
        'raw-inventory-evidence', 'command-output', 'normalized-inventory-history',
        'audit-events', 'transient-auth-device-state', 'operation-delivery-attempts',
        'operations', 'command-analytics'
    ));
