CREATE TABLE fleet_diagnostics_levels (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    daemon_level text NOT NULL CHECK (daemon_level IN ('error', 'info', 'debug')),
    containment_level text NOT NULL CHECK (containment_level IN ('error', 'info', 'debug')),
    root_helper_level text NOT NULL CHECK (root_helper_level IN ('error', 'info', 'debug')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    set_by_user_id uuid NOT NULL REFERENCES users (id),
    CHECK (expires_at > issued_at)
);

CREATE TABLE device_diagnostics_levels (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    daemon_level text NOT NULL CHECK (daemon_level IN ('error', 'info', 'debug')),
    containment_level text NOT NULL CHECK (containment_level IN ('error', 'info', 'debug')),
    root_helper_level text NOT NULL CHECK (root_helper_level IN ('error', 'info', 'debug')),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    set_by_user_id uuid NOT NULL REFERENCES users (id),
    CHECK (expires_at > issued_at)
);

REVOKE ALL ON fleet_diagnostics_levels, device_diagnostics_levels FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON fleet_diagnostics_levels, device_diagnostics_levels TO brewmdm_app;
