-- Upgrade-safety state is endpoint-reported but server-owned once accepted.
-- The ordinary operation adapter binds an incoming chain to its exact offer;
-- this schema deliberately stores no mutation result.
CREATE TABLE upgrade_safety_deferrals (
    deferral_id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    operation_id uuid NOT NULL,
    delivery_attempt_id uuid NOT NULL,
    offer_digest text NOT NULL CHECK (offer_digest ~ '^[A-Za-z0-9_-]{43}$'),
    policy_effective_revision bigint NOT NULL CHECK (policy_effective_revision >= 0),
    policy_authenticated_envelope_digest text NOT NULL CHECK (policy_authenticated_envelope_digest ~ '^[A-Za-z0-9_-]{43}$'),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    target_version text NOT NULL CHECK (target_version <> ''),
    upgrade_requirement_id uuid NOT NULL,
    deadline_at bigint CHECK (deadline_at >= 0),
    deadline_disposition text NOT NULL CHECK (deadline_disposition IN ('not-reached', 'blocked-detection-unavailable', 'forced')),
    state text NOT NULL CHECK (state IN ('evaluating', 'deferred-blocking-process', 'deferred-quiet-hours', 'notification-grace', 'ready', 'detection-unavailable', 'deadline-blocked-detection-unavailable', 'deadline-forced', 'started', 'superseded-policy-changed', 'cancelled-requirement-removed', 'superseded-operation-invalidated')),
    deferral_count bigint NOT NULL CHECK (deferral_count >= 0),
    sequence bigint NOT NULL CHECK (sequence >= 0),
    status_digest text NOT NULL CHECK (status_digest ~ '^[A-Za-z0-9_-]{43}$'),
    accepted_at timestamptz NOT NULL,
    terminal_at timestamptz,
    UNIQUE (device_id, operation_id, delivery_attempt_id),
    UNIQUE (device_id, deferral_id)
);

CREATE TABLE upgrade_safety_deferral_events (
    deferral_id uuid NOT NULL REFERENCES upgrade_safety_deferrals(deferral_id),
    sequence bigint NOT NULL CHECK (sequence >= 0),
    status_digest text NOT NULL CHECK (status_digest ~ '^[A-Za-z0-9_-]{43}$'),
    accepted_at timestamptz NOT NULL,
    receipt jsonb NOT NULL CHECK (jsonb_typeof(receipt) = 'object'),
    PRIMARY KEY (deferral_id, sequence),
    UNIQUE (deferral_id, status_digest)
);

CREATE INDEX upgrade_safety_deferrals_device_current_idx
    ON upgrade_safety_deferrals (device_id, accepted_at DESC);

REVOKE ALL ON upgrade_safety_deferrals, upgrade_safety_deferral_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON upgrade_safety_deferrals, upgrade_safety_deferral_events TO brewmdm_app;
