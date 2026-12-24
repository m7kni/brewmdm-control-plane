-- Automatic remediation is a default-deny, upgrade-only controller.  This
-- schema deliberately has no operation-kind setting: unattended removal is
-- not a configurable capability.
CREATE TABLE remediation_global_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    enabled boolean NOT NULL DEFAULT false,
    minimum_severity text NOT NULL DEFAULT 'high'
        CHECK (minimum_severity IN ('high', 'critical')),
    minimum_confidence numeric NOT NULL DEFAULT 0.80
        CHECK (minimum_confidence > 0 AND minimum_confidence <= 1),
    minimum_dwell_seconds bigint NOT NULL DEFAULT 21600
        CHECK (minimum_dwell_seconds > 0 AND minimum_dwell_seconds <= 9223372036),
    maximum_evidence_age_seconds bigint NOT NULL DEFAULT 86400
        CHECK (maximum_evidence_age_seconds > 0 AND maximum_evidence_age_seconds <= 9223372036),
    remediate_known_exploited boolean NOT NULL DEFAULT false,
    manual_halted boolean NOT NULL DEFAULT false,
    failure_halted boolean NOT NULL DEFAULT false,
    changed_by_user_id uuid REFERENCES users (id),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
INSERT INTO remediation_global_settings (singleton, enabled) VALUES (true, false);

CREATE TABLE remediation_ring_settings (
    ring text PRIMARY KEY CHECK (ring IN ('canary', 'early', 'broad')),
    enabled boolean NOT NULL DEFAULT false,
    wave_limit bigint NOT NULL CHECK (wave_limit > 0 AND wave_limit <= 1000),
    rate_window_seconds bigint NOT NULL DEFAULT 86400
        CHECK (rate_window_seconds > 0 AND rate_window_seconds <= 9223372036),
    changed_by_user_id uuid NOT NULL REFERENCES users (id),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE remediation_configuration_audit (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    ring text CHECK (ring IN ('canary', 'early', 'broad')),
    action text NOT NULL DEFAULT 'settings'
        CHECK (action IN ('settings', 'failure-halt-cleared', 'promotion',
            'automatic-failure-halt',
            'package-excluded', 'package-exclusion-removed',
            'group-excluded', 'group-exclusion-removed')),
    subject text,
    enabled boolean NOT NULL,
    wave_limit bigint CHECK (wave_limit > 0 AND wave_limit <= 1000),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((ring IS NULL AND wave_limit IS NULL) OR (ring IS NOT NULL AND wave_limit IS NOT NULL))
);
CREATE INDEX remediation_configuration_audit_occurred_idx ON remediation_configuration_audit (occurred_at DESC, id DESC);
CREATE UNIQUE INDEX remediation_configuration_audit_failure_event_idx
    ON remediation_configuration_audit (action, subject)
    WHERE action = 'automatic-failure-halt';

-- A promotion is an auditable, explicit fact. Canary needs no predecessor;
-- early and broad never infer a promotion from their enablement setting.
CREATE TABLE remediation_ring_promotions (
    ring text PRIMARY KEY CHECK (ring IN ('early', 'broad')),
    promoted_by_user_id uuid NOT NULL REFERENCES users (id),
    promoted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    reason text NOT NULL CHECK (reason <> '')
);

-- Exclusions are deny-only. They remove automatic eligibility and are not a
-- way to select a package, target, or operation kind.
CREATE TABLE remediation_package_exclusions (
    package_identity text PRIMARY KEY CHECK (package_identity <> ''),
    excluded_by_user_id uuid NOT NULL REFERENCES users (id),
    excluded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE remediation_group_exclusions (
    group_id uuid PRIMARY KEY REFERENCES device_groups (id) ON DELETE RESTRICT,
    excluded_by_user_id uuid NOT NULL REFERENCES users (id),
    excluded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

-- This joins an ordinary upgrade operation to its automatic decision.  The
-- constraint is the database backstop for the permanent upgrade-only rule.
CREATE TABLE remediation_automatic_actions (
    operation_id uuid PRIMARY KEY REFERENCES operations (id) ON DELETE RESTRICT,
    ring text NOT NULL CHECK (ring IN ('canary', 'early', 'broad')),
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    advisory_id text NOT NULL CHECK (advisory_id <> ''),
    finding_id text NOT NULL CHECK (finding_id <> ''),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    operation_kind text NOT NULL CHECK (operation_kind = 'upgrade'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX remediation_automatic_actions_window_idx ON remediation_automatic_actions (ring, created_at DESC);
CREATE UNIQUE INDEX remediation_automatic_actions_finding_idx
    ON remediation_automatic_actions (device_id, advisory_id, package_identity);

CREATE FUNCTION enforce_remediation_automatic_upgrade()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM operations
        WHERE id = NEW.operation_id
          AND command_kind = 'homebrew-upgrade'
          AND package_kind = 'formula'
    ) THEN
        RAISE EXCEPTION 'automatic remediation operation must be a formula upgrade';
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER remediation_automatic_actions_upgrade_only
BEFORE INSERT OR UPDATE ON remediation_automatic_actions
FOR EACH ROW EXECUTE FUNCTION enforce_remediation_automatic_upgrade();

-- Scheduler decisions are append-only, including no-op dispositions. This is
-- the reportable record for disabled, halted, stale, and excluded findings.
CREATE TABLE remediation_decisions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id text NOT NULL,
    ring text CHECK (ring IN ('canary', 'early', 'broad')),
    device_id uuid REFERENCES managed_endpoints (id),
    advisory_id text,
    package_identity text,
    outcome text NOT NULL CHECK (outcome IN ('created', 'skipped')),
    reason text NOT NULL,
    operation_id uuid REFERENCES operations (id) ON DELETE RESTRICT,
    decided_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((outcome = 'created') = (operation_id IS NOT NULL))
);
CREATE INDEX remediation_decisions_recent_idx ON remediation_decisions (decided_at DESC, id DESC);

REVOKE ALL ON remediation_global_settings, remediation_ring_settings, remediation_configuration_audit, remediation_ring_promotions, remediation_package_exclusions, remediation_group_exclusions, remediation_automatic_actions, remediation_decisions FROM PUBLIC;
GRANT SELECT ON remediation_global_settings, remediation_ring_settings, remediation_configuration_audit, remediation_ring_promotions, remediation_package_exclusions, remediation_group_exclusions, remediation_automatic_actions, remediation_decisions TO brewmdm_app;
GRANT INSERT, UPDATE, DELETE ON remediation_global_settings, remediation_ring_settings, remediation_ring_promotions, remediation_package_exclusions, remediation_group_exclusions TO brewmdm_app;
GRANT INSERT ON remediation_configuration_audit, remediation_automatic_actions, remediation_decisions TO brewmdm_app;
