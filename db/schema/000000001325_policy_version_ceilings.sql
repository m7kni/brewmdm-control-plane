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
