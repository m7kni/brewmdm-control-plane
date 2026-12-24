-- User-origin observations are deliberately separate from BrewMDM-owned command telemetry.
CREATE TABLE command_analytics_user_origin_control (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL
);
INSERT INTO command_analytics_user_origin_control (singleton, enabled) VALUES (true, true);

CREATE TABLE command_analytics_user_origin_statuses (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    status text NOT NULL CHECK (status IN ('external-manager-present', 'collision-check-unavailable', 'shim-absent', 'shim-invalid', 'handoff-unavailable', 'available')),
    accepted_at timestamptz NOT NULL
);

CREATE TABLE command_analytics_user_origin_windows (
    device_id uuid NOT NULL REFERENCES managed_endpoints(id) ON DELETE CASCADE,
    window_started_at timestamptz NOT NULL,
    window_ended_at timestamptz NOT NULL CHECK (window_ended_at > window_started_at),
    truncated boolean NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, window_started_at, window_ended_at)
);

CREATE TABLE command_analytics_user_origin_counters (
    device_id uuid NOT NULL,
    window_started_at timestamptz NOT NULL,
    window_ended_at timestamptz NOT NULL,
    subcommand text NOT NULL,
    argument_shape text NOT NULL,
    invocation_count bigint NOT NULL CHECK (invocation_count > 0),
    last_run_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, window_started_at, window_ended_at, subcommand, argument_shape),
    FOREIGN KEY (device_id, window_started_at, window_ended_at)
        REFERENCES command_analytics_user_origin_windows(device_id, window_started_at, window_ended_at)
        ON DELETE CASCADE
);

CREATE INDEX command_analytics_user_origin_windows_freshness_idx
    ON command_analytics_user_origin_windows (device_id, accepted_at DESC);
CREATE INDEX command_analytics_user_origin_windows_retention_idx
    ON command_analytics_user_origin_windows (window_ended_at, device_id);

REVOKE ALL ON command_analytics_user_origin_control, command_analytics_user_origin_statuses,
    command_analytics_user_origin_windows, command_analytics_user_origin_counters FROM PUBLIC;
GRANT SELECT, UPDATE ON command_analytics_user_origin_control TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON command_analytics_user_origin_statuses,
    command_analytics_user_origin_windows TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON command_analytics_user_origin_counters TO brewmdm_app;
