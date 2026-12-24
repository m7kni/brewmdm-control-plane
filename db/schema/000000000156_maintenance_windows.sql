-- Named blackout policy shared by scheduled operation and automatic-remediation
-- admission. A window is subject-neutral; its scope is resolved against the
-- current fleet or group membership when work is admitted.
CREATE TABLE maintenance_windows (
    id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE CHECK (name = btrim(name) AND length(name) BETWEEN 1 AND 120),
    kind text NOT NULL CHECK (kind IN ('one-off', 'weekly')),
    time_basis text NOT NULL CHECK (time_basis IN ('fixed', 'device-local')),
    fixed_timezone text,
    fixed_start timestamptz,
    fixed_end timestamptz,
    local_start timestamp without time zone,
    local_end timestamp without time zone,
    weekdays smallint,
    start_minute smallint,
    end_minute smallint,
    enabled boolean NOT NULL DEFAULT true,
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK (
        (kind = 'one-off' AND weekdays IS NULL AND start_minute IS NULL AND end_minute IS NULL)
        OR
        (kind = 'weekly' AND fixed_start IS NULL AND fixed_end IS NULL AND local_start IS NULL AND local_end IS NULL
         AND weekdays BETWEEN 1 AND 127 AND start_minute BETWEEN 0 AND 1439
         AND end_minute BETWEEN 0 AND 1439 AND start_minute <> end_minute)
    ),
    CHECK (
        (kind = 'one-off' AND time_basis = 'fixed' AND fixed_timezone IS NULL
         AND fixed_start IS NOT NULL AND fixed_end > fixed_start
         AND local_start IS NULL AND local_end IS NULL)
        OR
        (kind = 'one-off' AND time_basis = 'device-local' AND fixed_timezone IS NULL
         AND fixed_start IS NULL AND fixed_end IS NULL
         AND local_start IS NOT NULL AND local_end > local_start)
        OR
        (kind = 'weekly' AND time_basis = 'fixed' AND fixed_timezone IS NOT NULL
         AND fixed_timezone = btrim(fixed_timezone) AND fixed_timezone <> '')
        OR
        (kind = 'weekly' AND time_basis = 'device-local' AND fixed_timezone IS NULL)
    )
);

CREATE TABLE maintenance_window_scopes (
    id uuid PRIMARY KEY,
    window_id uuid NOT NULL REFERENCES maintenance_windows (id) ON DELETE CASCADE,
    scope_kind text NOT NULL CHECK (scope_kind IN ('fleet', 'group')),
    group_id uuid REFERENCES device_groups (id),
    CHECK ((scope_kind = 'fleet') = (group_id IS NULL))
);

CREATE UNIQUE INDEX maintenance_window_scope_identity_idx
    ON maintenance_window_scopes (window_id, scope_kind, group_id) NULLS NOT DISTINCT;
CREATE UNIQUE INDEX maintenance_window_one_fleet_scope_idx
    ON maintenance_window_scopes (window_id) WHERE scope_kind = 'fleet';
CREATE INDEX maintenance_window_group_scope_idx
    ON maintenance_window_scopes (group_id, window_id) WHERE scope_kind = 'group';

REVOKE ALL ON maintenance_windows, maintenance_window_scopes FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (name, enabled, updated_at), DELETE ON maintenance_windows TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON maintenance_window_scopes TO brewmdm_app;
