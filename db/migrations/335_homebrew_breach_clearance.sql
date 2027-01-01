-- brewmdm-migration: 335
-- from-digest: c34e45caff4eea0c89877e3c03b2ce39f0d24f378fda2db092765a7a454f3ba2
-- to-digest: 37f0c7f444b31225fd5682e515591485efa7c9113a4564dd8c8e51731617a881
-- A clearance marks the exact report reviewed. Reports and their original
-- acknowledgements remain immutable.
CREATE TABLE homebrew_containment_clearances (
    device_id uuid NOT NULL,
    execution_id uuid NOT NULL,
    actor_user_id uuid NOT NULL REFERENCES users (id),
    cleared_at timestamptz NOT NULL,
    reason text NOT NULL CHECK (octet_length(reason) BETWEEN 1 AND 1024 AND reason !~ '[[:cntrl:]]'),
    PRIMARY KEY (device_id, execution_id),
    FOREIGN KEY (device_id, execution_id)
        REFERENCES homebrew_containment_reports (device_id, execution_id) ON DELETE CASCADE
);

REVOKE ALL ON homebrew_containment_clearances FROM PUBLIC;
GRANT SELECT, INSERT ON homebrew_containment_clearances TO brewmdm_app;

ALTER TABLE device_homebrew_compliance_state
    DROP CONSTRAINT device_homebrew_compliance_state_status_check,
    DROP CONSTRAINT device_homebrew_compliance_state_check,
    DROP CONSTRAINT device_homebrew_compliance_state_check1,
    ADD CONSTRAINT device_homebrew_compliance_state_status_check
        CHECK (status IN ('compliant', 'non-compliant', 'not-evaluated')),
    ADD CONSTRAINT device_homebrew_compliance_state_violation_window_check CHECK (
        (status IN ('compliant', 'not-evaluated') AND first_violation_at IS NULL AND last_violation_at IS NULL)
        OR
        (status = 'non-compliant' AND first_violation_at IS NOT NULL AND last_violation_at IS NOT NULL
            AND first_violation_at <= last_violation_at)
    );

INSERT INTO audit_event_types (event_type) VALUES ('homebrew.containment-cleared');
ALTER TABLE audit_events ADD CONSTRAINT audit_events_homebrew_clearance_check CHECK (
    CASE WHEN event_type <> 'homebrew.containment-cleared' THEN true
    ELSE (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data - ARRAY['executionId', 'status'] = '{}'::jsonb
        AND jsonb_typeof(data->'executionId') = 'string'
        AND (data->>'executionId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND (data->>'executionId') <> '00000000-0000-0000-0000-000000000000'
        AND data->>'status' IN ('compliant', 'not-evaluated')
    ) IS TRUE END
);
