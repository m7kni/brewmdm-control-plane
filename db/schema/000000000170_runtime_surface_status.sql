CREATE TABLE device_runtime_surface_status (
    device_id uuid PRIMARY KEY REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    state text NOT NULL CHECK (state IN ('startup-retrying', 'surfaces-ready')),
    reported_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL
);

CREATE INDEX device_runtime_surface_status_state_idx
    ON device_runtime_surface_status (state, reported_at DESC, device_id);

REVOKE ALL ON device_runtime_surface_status FROM PUBLIC;
GRANT SELECT, INSERT ON device_runtime_surface_status TO brewmdm_app;
GRANT UPDATE (state, reported_at, updated_at) ON device_runtime_surface_status TO brewmdm_app;
