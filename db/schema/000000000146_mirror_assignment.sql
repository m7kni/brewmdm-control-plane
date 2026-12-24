CREATE TABLE mirror_assignments (
    assignment_id uuid PRIMARY KEY,
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity (instance_id),
    assignment_revision bigint NOT NULL UNIQUE CHECK (assignment_revision > 0),
    materialisation_plan_id uuid NOT NULL,
    materialisation_plan_digest text NOT NULL CHECK (materialisation_plan_digest ~ '^[A-Za-z0-9_-]{43}$'),
    assignment_raw bytea NOT NULL CHECK (octet_length(assignment_raw) > 0),
    assignment_digest text NOT NULL CHECK (assignment_digest ~ '^[A-Za-z0-9_-]{43}$'),
    created_by_owner_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (assignment_id, assignment_revision, assignment_digest)
);

CREATE TABLE mirror_assignment_targets (
    assignment_id uuid NOT NULL REFERENCES mirror_assignments (assignment_id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    PRIMARY KEY (assignment_id, endpoint_id)
);

CREATE INDEX mirror_assignment_targets_endpoint_revision
    ON mirror_assignment_targets (endpoint_id, assignment_id);

CREATE TABLE mirror_assignment_endpoint_state (
    endpoint_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    highest_assignment_id uuid NOT NULL,
    highest_assignment_revision bigint NOT NULL CHECK (highest_assignment_revision > 0),
    highest_assignment_digest text NOT NULL CHECK (highest_assignment_digest ~ '^[A-Za-z0-9_-]{43}$'),
    effective_state text CHECK (effective_state IN ('selected', 'cleared')),
    effective_at timestamptz,
    CHECK ((effective_state IS NULL) = (effective_at IS NULL))
);

CREATE TABLE mirror_assignment_events (
    instance_id uuid NOT NULL REFERENCES brewmdm_instance_identity (instance_id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    event_kind text NOT NULL CHECK (event_kind IN ('receipt', 'effective')),
    event_id uuid NOT NULL,
    event_raw bytea NOT NULL CHECK (octet_length(event_raw) > 0),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (event_id)
);

CREATE TABLE mirror_assignment_publication_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    assignment_id uuid NOT NULL UNIQUE REFERENCES mirror_assignments (assignment_id),
    actor_owner_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

ALTER TABLE audit_events DROP CONSTRAINT audit_events_event_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check CHECK (event_type IN ('foundation.started', 'user.bootstrapped', 'user.authenticated', 'credential.disabled', 'recovery.session.created', 'recovery.address.registered', 'recovery.address.changed', 'recovery.token.issued', 'recovery.token.consumed', 'recovery.token.failed', 'recovery.request.unknown', 'development.authentication.used', 'device.enrollment.approved', 'device.enrollment.rejected', 'device.enrollment.completed', 'device.authentication.anomaly', 'device.key.rotated', 'device.authority.revoked', 'device.retirement.completed', 'device.update-ring.assigned', 'device.stopped-reporting', 'diagnostics.levels.changed', 'homebrew-inventory-observation-accepted', 'homebrew.containment-recorded', 'homebrew.containment-violation', 'policy.activated', 'retention.maintenance.completed', 'retention.policy.changed', 'invitation.created', 'invitation.accepted', 'operation.created', 'operation.cancelled', 'operation.schedule.created', 'operation.schedule.cancelled', 'operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired', 'operation.target.terminal', 'operation.target.dead-lettered', 'export.materialized', 'homebrew.mirror-assignment.published'));
ALTER TABLE audit_events DROP CONSTRAINT audit_events_check1;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_check1 CHECK (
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
    OR (event_type = 'device.enrollment.completed' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'device.authentication.anomaly' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'device.key.rotated' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'device.stopped-reporting' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'device.authority.revoked' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type = 'device.retirement.completed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
    OR (event_type = 'device.update-ring.assigned' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type = 'diagnostics.levels.changed' AND actor_user_id IS NOT NULL)
    OR (event_type = 'homebrew-inventory-observation-accepted' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'homebrew.containment-violation' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'homebrew.containment-recorded' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'policy.activated' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type = 'retention.maintenance.completed' AND actor_user_id IS NULL AND subject_id IS NULL)
    OR (event_type = 'retention.policy.changed' AND actor_user_id IS NOT NULL AND subject_id IS NULL)
    OR (event_type = 'invitation.created' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type = 'invitation.accepted' AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'operation.created' AND subject_id IS NOT NULL AND ((actor_user_id IS NOT NULL AND actor_device_id IS NULL) OR (actor_user_id IS NULL AND actor_device_id IS NOT NULL)))
    OR (event_type = 'operation.cancelled' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type IN ('operation.schedule.created', 'operation.schedule.cancelled') AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type IN ('operation.schedule.materialized', 'operation.schedule.failed', 'operation.schedule.expired') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type IN ('operation.target.terminal', 'operation.target.dead-lettered') AND actor_user_id IS NULL AND subject_id IS NOT NULL)
    OR (event_type = 'export.materialized' AND actor_user_id IS NOT NULL AND subject_id IS NOT NULL)
    OR (event_type = 'homebrew.mirror-assignment.published' AND actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL)
);

REVOKE ALL ON mirror_assignments, mirror_assignment_targets,
    mirror_assignment_endpoint_state, mirror_assignment_events,
    mirror_assignment_publication_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON mirror_assignments, mirror_assignment_targets,
    mirror_assignment_events, mirror_assignment_publication_receipts TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON mirror_assignment_endpoint_state TO brewmdm_app;
