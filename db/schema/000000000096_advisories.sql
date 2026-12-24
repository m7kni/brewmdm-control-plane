-- Advisory data is derived from current inventory. Each assessment keeps its
-- exact source observation, while provider requests receive only de-duplicated
-- upstream package coordinates (never a device or observation identifier).
CREATE TABLE advisory_refreshes (
    id uuid PRIMARY KEY,
    provider text NOT NULL CHECK (provider IN ('osv', 'nvd', 'multi')),
    provider_state text NOT NULL CHECK (provider_state IN ('available', 'unavailable', 'disabled')),
    inventory_as_of timestamptz NOT NULL,
    provider_as_of timestamptz NOT NULL,
    completed_at timestamptz NOT NULL,
    CHECK (completed_at >= inventory_as_of)
);

CREATE TABLE advisory_package_assessments (
    refresh_id uuid NOT NULL REFERENCES advisory_refreshes (id) ON DELETE CASCADE,
    device_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('formula', 'cask')),
    tap_key text NOT NULL,
    token text NOT NULL CHECK (token <> ''),
    installed_version text NOT NULL CHECK (installed_version <> ''),
    assessment_state text NOT NULL CHECK (assessment_state IN ('unmapped', 'zero-findings', 'findings', 'provider-unavailable', 'disabled')),
    upstream_ecosystem text,
    upstream_name text,
    mapping_confidence text CHECK (mapping_confidence IN ('curated')),
    mapping_provenance text,
    mapping_catalogue_version text,
    PRIMARY KEY (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version),
    FOREIGN KEY (device_id, observation_id)
        REFERENCES homebrew_inventory_observations (device_id, observation_id) ON DELETE CASCADE,
    CHECK (
        (assessment_state = 'unmapped' AND upstream_ecosystem IS NULL AND upstream_name IS NULL AND mapping_confidence IS NULL AND mapping_provenance IS NULL AND mapping_catalogue_version IS NULL)
        OR (assessment_state IN ('zero-findings', 'findings', 'provider-unavailable', 'disabled') AND upstream_ecosystem IS NOT NULL AND upstream_name IS NOT NULL AND mapping_confidence IS NOT NULL AND mapping_provenance IS NOT NULL AND mapping_catalogue_version IS NOT NULL)
    )
);

CREATE INDEX advisory_package_assessments_current_idx
    ON advisory_package_assessments (device_id, observation_id, assessment_state, token);

CREATE TABLE advisory_findings (
    refresh_id uuid NOT NULL,
    device_id uuid NOT NULL,
    observation_id uuid NOT NULL,
    kind text NOT NULL,
    tap_key text NOT NULL,
    token text NOT NULL,
    installed_version text NOT NULL,
    advisory_id text NOT NULL CHECK (advisory_id <> ''),
    severity text NOT NULL,
    affected_range jsonb NOT NULL CHECK (jsonb_typeof(affected_range) = 'array'),
    fixed_version text,
    source text NOT NULL CHECK (source IN ('osv.dev', 'nvd.nist.gov')),
    mapping_confidence text NOT NULL CHECK (mapping_confidence = 'curated'),
    epss_score numeric CHECK (epss_score >= 0 AND epss_score <= 1),
    epss_percentile numeric CHECK (epss_percentile >= 0 AND epss_percentile <= 1),
    known_exploited boolean,
    exploitation_as_of date,
    PRIMARY KEY (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version, advisory_id),
    FOREIGN KEY (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version)
        REFERENCES advisory_package_assessments (refresh_id, device_id, observation_id, kind, tap_key, token, installed_version)
        ON DELETE CASCADE
);

CREATE INDEX advisory_findings_current_idx
    ON advisory_findings (advisory_id, severity, token);

REVOKE ALL ON advisory_refreshes, advisory_package_assessments, advisory_findings FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON advisory_refreshes, advisory_package_assessments, advisory_findings TO brewmdm_app;
