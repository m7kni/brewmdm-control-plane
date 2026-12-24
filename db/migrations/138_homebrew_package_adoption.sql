-- brewmdm-migration: 138
-- from-digest: 49bc5f13e406f070dbfa9987f5df5fa08a6f8ecddeb31e2f9dab19d2e57ff08a
-- to-digest: 597b6de50b530bb823c0f291f02fa911fe86a8a3c0a8c68f13517551bf4fdcbc

-- Required-package adoption (BMC-0115). A decision is recorded only when a
-- required package's state changes; the current row points at the latest one
-- and records the newest inventory head that confirmed it. Unknown or stale
-- inventory never produces a decision, and no decision creates an operation.
CREATE TABLE homebrew_package_adoption_decisions (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL CHECK (tap_key <> ''),
    token text NOT NULL CHECK (token <> ''),
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    minimum_version text CHECK (minimum_version IS NULL OR minimum_version <> ''),
    observation_id uuid NOT NULL,
    collected_at timestamptz NOT NULL,
    decided_at timestamptz NOT NULL,
    state text NOT NULL CHECK (state IN ('absent', 'adopted', 'platform-installed', 'conflict')),
    conflict text CHECK (conflict IN ('wrong-tap', 'mixed-tap', 'tap-unverifiable', 'out-of-window', 'version-unverifiable')),
    incarnation_id uuid,
    version_window_id uuid,
    witness_id uuid,
    observed_versions jsonb NOT NULL CHECK (jsonb_typeof(observed_versions) = 'array'),
    observed_taps jsonb NOT NULL CHECK (jsonb_typeof(observed_taps) = 'array'),
    install_execution_id uuid,
    CHECK ((state = 'conflict') = (conflict IS NOT NULL)),
    -- Adoption and platform installation name one witnessed incarnation in the
    -- required tap; absence and tap conflicts name none.
    CHECK ((incarnation_id IS NULL) = (version_window_id IS NULL) AND (incarnation_id IS NULL) = (witness_id IS NULL)),
    CHECK (state NOT IN ('adopted', 'platform-installed') OR incarnation_id IS NOT NULL),
    CHECK (conflict IS NULL OR conflict NOT IN ('out-of-window', 'version-unverifiable') OR incarnation_id IS NOT NULL),
    CHECK (state <> 'absent' OR incarnation_id IS NULL),
    CHECK (conflict IS NULL OR conflict NOT IN ('wrong-tap', 'tap-unverifiable') OR incarnation_id IS NULL),
    -- An adopted package is by definition one the platform has no record of
    -- installing; an absent one has nothing installed.
    CHECK (state NOT IN ('adopted', 'absent') OR install_execution_id IS NULL),
    FOREIGN KEY (device_id, kind, tap_key, token, incarnation_id, version_window_id, witness_id)
        REFERENCES homebrew_package_inventory_witnesses (device_id, kind, tap_key, token, incarnation_id, version_window_id, id)
);

CREATE INDEX homebrew_package_adoption_decisions_identity_idx
    ON homebrew_package_adoption_decisions (device_id, kind, tap_key, token, collected_at);

CREATE TABLE homebrew_package_adoption_current (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL CHECK (tap_key <> ''),
    token text NOT NULL CHECK (token <> ''),
    decision_id uuid NOT NULL REFERENCES homebrew_package_adoption_decisions (id),
    confirmed_observation_id uuid NOT NULL,
    confirmed_collected_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, kind, tap_key, token)
);

REVOKE ALL ON homebrew_package_adoption_decisions, homebrew_package_adoption_current FROM PUBLIC;
GRANT SELECT, INSERT ON homebrew_package_adoption_decisions TO brewmdm_app;
GRANT SELECT, INSERT, DELETE ON homebrew_package_adoption_current TO brewmdm_app;
GRANT UPDATE (decision_id, confirmed_observation_id, confirmed_collected_at)
    ON homebrew_package_adoption_current TO brewmdm_app;

CREATE FUNCTION refuse_homebrew_package_adoption_decision_mutation() RETURNS trigger
    LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'package adoption decisions are immutable';
END;
$$;
REVOKE ALL ON FUNCTION refuse_homebrew_package_adoption_decision_mutation() FROM PUBLIC;
CREATE TRIGGER homebrew_package_adoption_decisions_immutable
    BEFORE UPDATE OR DELETE ON homebrew_package_adoption_decisions
    FOR EACH ROW EXECUTE FUNCTION refuse_homebrew_package_adoption_decision_mutation();
CREATE TRIGGER homebrew_package_adoption_decisions_no_truncate
    BEFORE TRUNCATE ON homebrew_package_adoption_decisions
    FOR EACH STATEMENT EXECUTE FUNCTION refuse_homebrew_package_adoption_decision_mutation();
