CREATE TABLE operation_schedule_maintenance_state (
    schedule_id uuid PRIMARY KEY REFERENCES operation_schedules (id) ON DELETE CASCADE,
    window_id uuid NOT NULL REFERENCES maintenance_windows (id) ON DELETE CASCADE,
    deferred_until timestamptz NOT NULL,
    reason text NOT NULL CHECK (reason IN ('window-blocked', 'device-timezone-unavailable'))
);

CREATE TABLE operation_schedule_maintenance_deferrals (
    id uuid PRIMARY KEY,
    schedule_id uuid NOT NULL REFERENCES operation_schedules (id),
    window_id uuid NOT NULL,
    subject_id uuid REFERENCES managed_endpoints (id),
    reason text NOT NULL CHECK (reason IN ('window-blocked', 'device-timezone-unavailable')),
    observed_at timestamptz NOT NULL,
    deferred_until timestamptz NOT NULL CHECK (deferred_until > observed_at)
);

CREATE TABLE operation_schedule_maintenance_overrides (
    schedule_id uuid PRIMARY KEY REFERENCES operation_schedules (id),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    confirmation text NOT NULL CHECK (confirmation = 'OVERRIDE MAINTENANCE WINDOW'),
    reason text NOT NULL CHECK (reason = btrim(reason) AND length(reason) BETWEEN 1 AND 500),
    occurred_at timestamptz NOT NULL
);

CREATE TABLE maintenance_window_audit (
    id uuid PRIMARY KEY,
    actor_user_id uuid REFERENCES users (id),
    action text NOT NULL CHECK (action IN ('created', 'deleted', 'schedule-override')),
    window_id uuid,
    schedule_id uuid,
    subject text NOT NULL CHECK (subject = btrim(subject) AND subject <> ''),
    occurred_at timestamptz NOT NULL,
    CHECK (
        (action IN ('created', 'deleted') AND window_id IS NOT NULL AND schedule_id IS NULL)
        OR
        (action = 'schedule-override' AND window_id IS NULL AND schedule_id IS NOT NULL)
    )
);

CREATE INDEX operation_schedule_maintenance_deferrals_schedule_idx
    ON operation_schedule_maintenance_deferrals (schedule_id, observed_at DESC);
CREATE INDEX maintenance_window_audit_occurred_idx
    ON maintenance_window_audit (occurred_at DESC, id DESC);

GRANT UPDATE (not_before) ON operation_schedules TO brewmdm_app;
REVOKE ALL ON operation_schedule_maintenance_state, operation_schedule_maintenance_deferrals,
    operation_schedule_maintenance_overrides, maintenance_window_audit FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON operation_schedule_maintenance_state TO brewmdm_app;
GRANT SELECT, INSERT ON operation_schedule_maintenance_deferrals, operation_schedule_maintenance_overrides, maintenance_window_audit TO brewmdm_app;
