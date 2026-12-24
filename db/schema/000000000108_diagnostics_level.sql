CREATE TABLE device_group_diagnostics_levels (
    group_id uuid PRIMARY KEY REFERENCES device_groups (id) ON DELETE CASCADE,
    daemon_level text NOT NULL CHECK (daemon_level IN ('error', 'info', 'debug')),
    containment_level text NOT NULL CHECK (containment_level IN ('error', 'info', 'debug')),
    root_helper_level text NOT NULL CHECK (root_helper_level IN ('error', 'info', 'debug')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    set_by_user_id uuid NOT NULL REFERENCES users (id),
    CHECK (expires_at > issued_at)
);

CREATE INDEX device_group_diagnostics_levels_expiry_idx
    ON device_group_diagnostics_levels (expires_at);

REVOKE ALL ON device_group_diagnostics_levels FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON device_group_diagnostics_levels TO brewmdm_app;
