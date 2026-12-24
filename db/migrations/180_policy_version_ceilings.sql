-- brewmdm-migration: 180
-- from-digest: 3fc0b4392ec39267522f9de10405073218b6a289919e16f64f93352eea855feb
-- to-digest: 2eb3051e94c331379e4dc3559ddbe145d3c8e353f7461e53bc4c1257caecff35

-- Per-package version ceilings (#246). A ceiling set belongs to one immutable
-- policy baseline: the rows are written with the baseline and never change, so
-- a changed ceiling is always a new baseline revision. The exact maximum text
-- is signed authority; the protocol's package version order owns its grammar
-- and its bounds.
CREATE TABLE policy_version_ceilings (
    baseline_revision bigint NOT NULL REFERENCES policy_baselines (revision),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    maximum_version text NOT NULL CHECK (maximum_version <> ''),
    PRIMARY KEY (baseline_revision, package_kind, package_identity)
);

REVOKE ALL ON policy_version_ceilings FROM PUBLIC;
GRANT SELECT, INSERT ON policy_version_ceilings TO brewmdm_app;

-- Version ceiling admission (#246) starts from the package being installed or
-- upgraded and walks to what it depends on; the existing index serves the other
-- direction.
CREATE INDEX device_homebrew_dependency_edge_current_dependent_idx
    ON device_homebrew_dependency_edge_current (dependent_token, dependent_tap_key);
