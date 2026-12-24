-- #1089: upgrade-safety intents per policy baseline, and per-device requirement
-- anchors that fix each required upgrade's first-required time and deadline.
CREATE TABLE policy_upgrade_safety_intents (
    baseline_revision bigint PRIMARY KEY REFERENCES policy_baselines (revision),
    intent jsonb NOT NULL CHECK (jsonb_typeof(intent) = 'object')
);

CREATE TABLE policy_upgrade_requirements (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    requirement_id uuid NOT NULL DEFAULT gen_random_uuid() UNIQUE,
    first_required_at bigint NOT NULL CHECK (first_required_at >= 0),
    deadline_at bigint CHECK (deadline_at >= first_required_at),
    PRIMARY KEY (device_id, kind, package_identity)
);

REVOKE ALL ON policy_upgrade_safety_intents, policy_upgrade_requirements FROM PUBLIC;
GRANT SELECT, INSERT ON policy_upgrade_safety_intents TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON policy_upgrade_requirements TO brewmdm_app;
GRANT UPDATE (deadline_at) ON policy_upgrade_requirements TO brewmdm_app;
