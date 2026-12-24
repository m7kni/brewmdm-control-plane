-- Catalogue availability has two intentionally separate evidence families.
-- Baseline rows are control-plane observations used for policy authoring;
-- endpoint rows are accepted inventory observations used for one endpoint's
-- compliance evaluation.  Neither table is an installation projection.
CREATE TABLE catalogue_availability_baseline_snapshots (
    id uuid PRIMARY KEY,
    generator_format text NOT NULL CHECK (generator_format <> ''),
    generated_at timestamptz NOT NULL,
    source_as_of timestamptz NOT NULL,
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    freshness_state text NOT NULL CHECK (freshness_state IN ('fresh', 'stale', 'partial')),
    complete boolean NOT NULL,
    activated_at timestamptz,
    CHECK (complete = (freshness_state <> 'partial')),
    CHECK ((complete AND activated_at IS NOT NULL) OR (NOT complete AND activated_at IS NULL))
);

CREATE TABLE catalogue_availability_baseline_state (
    singleton boolean PRIMARY KEY CHECK (singleton),
    current_snapshot_id uuid NOT NULL REFERENCES catalogue_availability_baseline_snapshots(id),
    activated_at timestamptz NOT NULL
);

CREATE TABLE catalogue_availability_baseline_rows (
    snapshot_id uuid NOT NULL REFERENCES catalogue_availability_baseline_snapshots(id),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    platform text NOT NULL CHECK (platform IN ('macos', 'linux')),
    architecture text NOT NULL CHECK (architecture IN ('arm64', 'x86_64')),
    status text NOT NULL CHECK (status IN ('bottle', 'no-bottle', 'hard-refused', 'unknown')),
    bottle_tag text,
    source text NOT NULL DEFAULT 'control-plane-baseline' CHECK (source = 'control-plane-baseline'),
    PRIMARY KEY (snapshot_id, package_kind, package_identity, platform, architecture),
    CHECK ((status = 'bottle') = (bottle_tag IS NOT NULL)),
    CHECK (status <> 'hard-refused' OR (package_kind = 'cask' AND platform = 'linux')),
    CHECK (bottle_tag IS NULL OR length(bottle_tag) > 0)
);

CREATE INDEX catalogue_availability_baseline_rows_lookup_idx
    ON catalogue_availability_baseline_rows (snapshot_id, package_kind, package_identity, platform, architecture);

CREATE TABLE catalogue_availability_endpoint_rows (
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    observation_id uuid NOT NULL,
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    platform text NOT NULL CHECK (platform IN ('macos', 'linux')),
    architecture text NOT NULL CHECK (architecture IN ('arm64', 'x86_64')),
    status text NOT NULL CHECK (status IN ('bottle', 'no-bottle', 'hard-refused')),
    bottle_tag text,
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    source text NOT NULL DEFAULT 'endpoint-confirmation' CHECK (source = 'endpoint-confirmation'),
    PRIMARY KEY (device_id, observation_id, package_kind, package_identity),
    FOREIGN KEY (device_id, observation_id)
        REFERENCES homebrew_inventory_observations(device_id, observation_id),
    CHECK ((status = 'bottle') = (bottle_tag IS NOT NULL)),
    CHECK (status <> 'hard-refused' OR (package_kind = 'cask' AND platform = 'linux')),
    CHECK (accepted_at >= collected_at),
    CHECK (bottle_tag IS NULL OR length(bottle_tag) > 0)
);

CREATE INDEX catalogue_availability_endpoint_rows_current_idx
    ON catalogue_availability_endpoint_rows (device_id, observation_id, package_kind, package_identity);

CREATE TABLE catalogue_availability_disagreement_events (
    id uuid PRIMARY KEY,
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    platform text NOT NULL CHECK (platform IN ('macos', 'linux')),
    architecture text NOT NULL CHECK (architecture IN ('arm64', 'x86_64')),
    endpoint_observation_id uuid NOT NULL,
    baseline_snapshot_id uuid NOT NULL REFERENCES catalogue_availability_baseline_snapshots(id),
    endpoint_status text NOT NULL CHECK (endpoint_status IN ('bottle', 'no-bottle', 'hard-refused')),
    endpoint_bottle_tag text,
    baseline_status text NOT NULL CHECK (baseline_status IN ('bottle', 'no-bottle', 'hard-refused', 'unknown')),
    baseline_bottle_tag text,
    detected_at timestamptz NOT NULL,
    superseded_by_disagreement_event_id uuid,
    superseded_by_inventory_observation_id uuid,
    superseded_by_baseline_snapshot_id uuid,
    FOREIGN KEY (device_id, endpoint_observation_id)
        REFERENCES homebrew_inventory_observations(device_id, observation_id),
    FOREIGN KEY (superseded_by_disagreement_event_id)
        REFERENCES catalogue_availability_disagreement_events(id),
    FOREIGN KEY (device_id, superseded_by_inventory_observation_id)
        REFERENCES homebrew_inventory_observations(device_id, observation_id),
    FOREIGN KEY (superseded_by_baseline_snapshot_id)
        REFERENCES catalogue_availability_baseline_snapshots(id),
    CHECK (endpoint_status <> baseline_status OR endpoint_bottle_tag IS DISTINCT FROM baseline_bottle_tag),
    CHECK (endpoint_status <> 'bottle' OR endpoint_bottle_tag IS NOT NULL),
    CHECK (baseline_status <> 'bottle' OR baseline_bottle_tag IS NOT NULL),
    CHECK (num_nonnulls(
        superseded_by_disagreement_event_id,
        superseded_by_inventory_observation_id,
        superseded_by_baseline_snapshot_id
    ) <= 1)
);

CREATE INDEX catalogue_availability_disagreement_events_lookup_idx
    ON catalogue_availability_disagreement_events (device_id, package_kind, package_identity, platform, architecture, detected_at DESC);

CREATE TABLE catalogue_availability_current_disagreements (
    device_id uuid NOT NULL REFERENCES managed_endpoints(id),
    package_kind text NOT NULL CHECK (package_kind IN ('formula', 'cask')),
    package_identity text NOT NULL CHECK (package_identity <> ''),
    platform text NOT NULL CHECK (platform IN ('macos', 'linux')),
    architecture text NOT NULL CHECK (architecture IN ('arm64', 'x86_64')),
    event_id uuid NOT NULL REFERENCES catalogue_availability_disagreement_events(id),
    PRIMARY KEY (device_id, package_kind, package_identity, platform, architecture)
);

REVOKE ALL ON catalogue_availability_baseline_snapshots,
    catalogue_availability_baseline_state,
    catalogue_availability_baseline_rows,
    catalogue_availability_endpoint_rows,
    catalogue_availability_disagreement_events,
    catalogue_availability_current_disagreements FROM PUBLIC;
GRANT SELECT, INSERT ON catalogue_availability_baseline_snapshots,
    catalogue_availability_baseline_rows,
    catalogue_availability_endpoint_rows TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE ON catalogue_availability_baseline_state,
    catalogue_availability_current_disagreements TO brewmdm_app;
GRANT SELECT, INSERT ON catalogue_availability_disagreement_events TO brewmdm_app;
GRANT UPDATE (
    superseded_by_disagreement_event_id,
    superseded_by_inventory_observation_id,
    superseded_by_baseline_snapshot_id
) ON catalogue_availability_disagreement_events TO brewmdm_app;
GRANT DELETE ON catalogue_availability_current_disagreements TO brewmdm_app;
