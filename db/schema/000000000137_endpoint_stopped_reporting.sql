ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_event_type_check CHECK (event_type IN (
        'foundation.started', 'user.bootstrapped', 'user.authenticated', 'credential.disabled',
        'recovery.session.created', 'recovery.address.registered', 'recovery.address.changed',
        'recovery.token.issued', 'recovery.token.consumed', 'recovery.token.failed', 'recovery.request.unknown',
        'development.authentication.used', 'device.enrollment.approved', 'device.enrollment.rejected',
        'device.enrollment.completed', 'device.authentication.anomaly', 'device.key.rotated',
        'device.authority.revoked', 'device.retirement.completed', 'device.update-ring.assigned',
        'device.stopped-reporting', 'diagnostics.levels.changed', 'homebrew-inventory-observation-accepted',
        'homebrew.containment-recorded', 'homebrew.containment-violation', 'policy.activated',
        'retention.maintenance.completed', 'retention.policy.changed', 'invitation.created', 'invitation.accepted',
        'operation.created', 'operation.cancelled', 'operation.schedule.created', 'operation.schedule.cancelled',
        'operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired',
        'operation.target.terminal', 'operation.target.dead-lettered', 'export.materialized'
    ));

ALTER TABLE audit_events DROP CONSTRAINT audit_events_check1;
ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_check1 CHECK (
        (event_type = 'foundation.started' AND actor_user_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'user.bootstrapped' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'user.authenticated' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND actor_user_id = subject_id)
        OR (event_type = 'credential.disabled' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'recovery.session.created' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('recovery.address.registered', 'recovery.address.changed') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND actor_user_id = subject_id)
        OR (event_type IN ('recovery.token.issued', 'recovery.token.consumed', 'recovery.token.failed') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'recovery.request.unknown' AND actor_user_id IS NULL AND subject_id IS NULL)
        OR (event_type = 'development.authentication.used' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('device.enrollment.approved', 'device.enrollment.rejected') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('device.enrollment.completed', 'device.authentication.anomaly', 'device.key.rotated', 'device.stopped-reporting') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.authority.revoked' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'device.retirement.completed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
        OR (event_type = 'device.update-ring.assigned' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'diagnostics.levels.changed' AND actor_user_id IS NOT NULL)
        OR (event_type IN ('homebrew-inventory-observation-accepted', 'homebrew.containment-violation', 'homebrew.containment-recorded') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'policy.activated' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('retention.maintenance.completed', 'retention.policy.changed') AND subject_id IS NULL AND (event_type <> 'retention.policy.changed' OR actor_user_id IS NOT NULL))
        OR (event_type = 'invitation.created' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type = 'invitation.accepted' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'operation.created' AND subject_id IS NOT NULL AND ((actor_user_id IS NOT NULL AND actor_device_id IS NULL) OR (actor_user_id IS NULL AND actor_device_id IS NOT NULL)))
        OR (event_type = 'operation.cancelled' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.schedule.created', 'operation.schedule.cancelled') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
        OR (event_type IN ('operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired', 'operation.target.terminal', 'operation.target.dead-lettered') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
        OR (event_type = 'export.materialized' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    );

CREATE TABLE endpoint_stopped_reporting (
    endpoint_id uuid PRIMARY KEY REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    reported_at timestamptz NOT NULL
);

REVOKE ALL ON endpoint_stopped_reporting FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON endpoint_stopped_reporting TO brewmdm_app;
