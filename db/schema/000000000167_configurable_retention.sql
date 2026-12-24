-- The stated retention policy is a closed per-data-class table. Bounds are
-- immutable application metadata: brewmdm_app can change only the effective
-- window and revision metadata. NULL means deliberately unbounded, never an
-- absent or defaulted setting.
CREATE TABLE retention_class_policies (
    retention_class text PRIMARY KEY CHECK (retention_class IN (
        'raw-inventory-evidence', 'command-output', 'normalized-inventory-history',
        'audit-events', 'transient-auth-device-state', 'operation-delivery-attempts',
        'operations', 'command-analytics', 'endpoint-log-diagnostic', 'endpoint-log-audit'
    )),
    display_name text NOT NULL CHECK (display_name <> ''),
    retention_days bigint,
    minimum_days bigint NOT NULL CHECK (minimum_days > 0),
    maximum_days bigint NOT NULL CHECK (maximum_days >= minimum_days),
    audit_floor_days bigint NOT NULL DEFAULT 0 CHECK (audit_floor_days >= 0 AND audit_floor_days <= minimum_days),
    unbounded_allowed boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by_owner_user_id uuid REFERENCES users(id),
    updated_at timestamptz NOT NULL,
    CHECK (
        (retention_days IS NULL AND unbounded_allowed)
        OR (retention_days IS NOT NULL AND retention_days BETWEEN GREATEST(minimum_days, audit_floor_days) AND maximum_days)
    )
);

CREATE TABLE retention_policy_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    revision bigint NOT NULL CHECK (revision > 0),
    updated_by_owner_user_id uuid REFERENCES users(id),
    updated_at timestamptz NOT NULL
);

-- This detail ledger is append-only and deliberately outlives ordinary audit
-- pruning. It makes a shortening explicit and reconstructs the exact policy
-- before and after every Owner mutation. Idempotency material is digest-only.
CREATE TABLE retention_policy_change_events (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    revision bigint NOT NULL UNIQUE CHECK (revision > 1),
    actor_owner_user_id uuid NOT NULL REFERENCES users(id),
    idempotency_digest bytea NOT NULL UNIQUE CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    previous_policy jsonb NOT NULL CHECK (jsonb_typeof(previous_policy) = 'object'),
    effective_policy jsonb NOT NULL CHECK (jsonb_typeof(effective_policy) = 'object'),
    shortening_confirmed boolean NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 8 AND 500),
    occurred_at timestamptz NOT NULL
);

-- A scheduler parent binds one complete class policy before any child class
-- selects candidates. A crash/retry therefore cannot mix revisions or turn a
-- completed child receipt into an authority mismatch after an Owner update.
CREATE TABLE retention_policy_run_snapshots (
    run_id uuid PRIMARY KEY REFERENCES maintenance_domain_runs(run_id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    policy jsonb NOT NULL CHECK (jsonb_typeof(policy) = 'object'),
    bound_at timestamptz NOT NULL
);

INSERT INTO retention_policy_state (singleton, revision, updated_at)
VALUES (true, 1, clock_timestamp());

INSERT INTO retention_class_policies
    (retention_class, display_name, retention_days, minimum_days, maximum_days, audit_floor_days, unbounded_allowed, revision, updated_at)
VALUES
    ('raw-inventory-evidence', 'Raw inventory evidence', 30, 1, 36500, 0, false, 1, clock_timestamp()),
    ('command-output', 'Command output', 30, 1, 365, 0, false, 1, clock_timestamp()),
    ('normalized-inventory-history', 'Normalized inventory history', NULL, 1, 36500, 0, true, 1, clock_timestamp()),
    ('audit-events', 'Audit events', 365, 365, 36500, 365, true, 1, clock_timestamp()),
    ('transient-auth-device-state', 'Transient authentication and device state', 1, 1, 30, 0, false, 1, clock_timestamp()),
    ('operation-delivery-attempts', 'Operation delivery attempts', 30, 1, 365, 0, false, 1, clock_timestamp()),
    ('operations', 'Operations', 365, 30, 36500, 0, true, 1, clock_timestamp()),
    ('command-analytics', 'Command analytics', NULL, 1, 36500, 0, true, 1, clock_timestamp()),
    ('endpoint-log-diagnostic', 'Diagnostic endpoint logs', 7, 1, 30, 0, false, 1, clock_timestamp()),
    ('endpoint-log-audit', 'Audit endpoint logs', 365, 365, 36500, 365, true, 1, clock_timestamp());

REVOKE ALL ON retention_class_policies, retention_policy_state, retention_policy_change_events, retention_policy_run_snapshots FROM PUBLIC;
GRANT SELECT ON retention_class_policies, retention_policy_state, retention_policy_change_events, retention_policy_run_snapshots TO brewmdm_app;
GRANT UPDATE (retention_days, revision, updated_by_owner_user_id, updated_at) ON retention_class_policies TO brewmdm_app;
GRANT UPDATE (revision, updated_by_owner_user_id, updated_at) ON retention_policy_state TO brewmdm_app;
GRANT INSERT ON retention_policy_change_events TO brewmdm_app;
GRANT INSERT ON retention_policy_run_snapshots TO brewmdm_app;
