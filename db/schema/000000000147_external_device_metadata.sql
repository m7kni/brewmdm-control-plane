-- Read-only external device metadata is retained beside, never on, the
-- BrewMDM endpoint and agent-observation tables.  A failed sync has no
-- snapshot and therefore cannot move the provider configuration's current
-- successful pointer.
CREATE TABLE external_device_metadata_provider_configurations (
    id uuid PRIMARY KEY,
    provider_kind text NOT NULL CHECK (provider_kind = 'microsoft_intune_graph'),
    tenant_id uuid NOT NULL,
    client_id uuid NOT NULL,
    secret_reference text NOT NULL CHECK (length(secret_reference) > 0),
    secret_version bigint NOT NULL CHECK (secret_version > 0),
    enabled boolean NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    current_snapshot_id uuid,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    UNIQUE (provider_kind, tenant_id)
);

CREATE TABLE external_device_metadata_sync_runs (
    id uuid PRIMARY KEY,
    provider_configuration_id uuid NOT NULL REFERENCES external_device_metadata_provider_configurations(id),
    started_at timestamptz NOT NULL,
    finished_at timestamptz NOT NULL CHECK (finished_at >= started_at),
    outcome text NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
    failure_class text,
    snapshot_id uuid,
    source_digest bytea CHECK (source_digest IS NULL OR octet_length(source_digest) = 32),
    CHECK ((outcome = 'failed') = (failure_class IS NOT NULL)),
    CHECK ((outcome = 'succeeded') = (snapshot_id IS NOT NULL AND source_digest IS NOT NULL)),
    UNIQUE (provider_configuration_id, id)
);

CREATE TABLE external_device_metadata_snapshots (
    id uuid PRIMARY KEY,
    provider_configuration_id uuid NOT NULL REFERENCES external_device_metadata_provider_configurations(id),
    sync_run_id uuid NOT NULL,
    retrieved_at timestamptz NOT NULL,
    published_at timestamptz NOT NULL,
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32),
    record_count bigint NOT NULL CHECK (record_count >= 0),
    UNIQUE (provider_configuration_id, id),
    UNIQUE (provider_configuration_id, sync_run_id),
    FOREIGN KEY (provider_configuration_id, sync_run_id)
        REFERENCES external_device_metadata_sync_runs(provider_configuration_id, id)
);

ALTER TABLE external_device_metadata_sync_runs
    ADD CONSTRAINT external_device_metadata_sync_runs_snapshot_fkey
    FOREIGN KEY (snapshot_id) REFERENCES external_device_metadata_snapshots(id)
    DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE external_device_metadata_provider_configurations
    ADD CONSTRAINT external_device_metadata_provider_configurations_snapshot_fkey
    FOREIGN KEY (current_snapshot_id) REFERENCES external_device_metadata_snapshots(id);

CREATE TABLE external_device_metadata_records (
    id uuid PRIMARY KEY,
    provider_configuration_id uuid NOT NULL REFERENCES external_device_metadata_provider_configurations(id),
    provider_kind text NOT NULL CHECK (provider_kind = 'microsoft_intune_graph'),
    external_device_id text NOT NULL CHECK (length(external_device_id) > 0),
    snapshot_id uuid NOT NULL REFERENCES external_device_metadata_snapshots(id),
    sync_run_id uuid NOT NULL,
    retrieved_at timestamptz NOT NULL,
    display_name text,
    serial_number text,
    model text,
    operating_system text,
    os_version text,
    owner_type text,
    compliance_state text,
    enrolled_at timestamptz,
    last_check_in_at timestamptz,
    enrollment_type text,
    entra_device_id uuid,
    registration_state text,
    group_membership_state text NOT NULL CHECK (group_membership_state IN ('not_collected', 'collected', 'unavailable')),
    transitive_group_ids jsonb NOT NULL CHECK (jsonb_typeof(transitive_group_ids) = 'array'),
    UNIQUE (snapshot_id, external_device_id),
    FOREIGN KEY (provider_configuration_id, sync_run_id)
        REFERENCES external_device_metadata_sync_runs(provider_configuration_id, id)
);

CREATE INDEX external_device_metadata_records_current_idx
    ON external_device_metadata_records (provider_configuration_id, snapshot_id, external_device_id);

CREATE TABLE external_device_metadata_correlations (
    id uuid PRIMARY KEY,
    provider_configuration_id uuid NOT NULL,
    snapshot_id uuid NOT NULL,
    external_record_id uuid REFERENCES external_device_metadata_records(id),
    endpoint_id uuid REFERENCES managed_endpoints(id),
    status text NOT NULL CHECK (status IN ('verified', 'high', 'uncorrelated', 'conflict')),
    confidence text NOT NULL CHECK (confidence IN ('verified', 'high', 'none')),
    evidence jsonb NOT NULL CHECK (jsonb_typeof(evidence) = 'object'),
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    evaluated_at timestamptz NOT NULL,
    CHECK (external_record_id IS NOT NULL OR endpoint_id IS NOT NULL),
    CHECK ((status IN ('verified', 'high')) = (external_record_id IS NOT NULL AND endpoint_id IS NOT NULL)),
    CHECK ((status = 'verified' AND confidence = 'verified') OR
           (status = 'high' AND confidence = 'high') OR
           (status IN ('uncorrelated', 'conflict') AND confidence = 'none')),
    FOREIGN KEY (provider_configuration_id, snapshot_id)
        REFERENCES external_device_metadata_snapshots(provider_configuration_id, id)
);

CREATE UNIQUE INDEX external_device_metadata_correlations_one_external
    ON external_device_metadata_correlations (snapshot_id, external_record_id)
    WHERE external_record_id IS NOT NULL;
CREATE UNIQUE INDEX external_device_metadata_correlations_one_endpoint
    ON external_device_metadata_correlations (snapshot_id, endpoint_id)
    WHERE endpoint_id IS NOT NULL;

CREATE INDEX external_device_metadata_correlations_snapshot_status_idx
    ON external_device_metadata_correlations (provider_configuration_id, snapshot_id, status);
CREATE INDEX external_device_metadata_correlations_endpoint_idx
    ON external_device_metadata_correlations (provider_configuration_id, endpoint_id, evaluated_at DESC);
CREATE INDEX external_device_metadata_correlations_external_idx
    ON external_device_metadata_correlations (provider_configuration_id, external_record_id, evaluated_at DESC);

-- Owner bindings are append-only revisions.  The application creates a new
-- revision when an Owner explicitly supersedes one; sync only reads active
-- rows and cannot reassign an external identifier.
CREATE TABLE external_device_metadata_owner_bindings (
    id uuid PRIMARY KEY,
    provider_configuration_id uuid NOT NULL REFERENCES external_device_metadata_provider_configurations(id),
    external_device_id text NOT NULL CHECK (length(external_device_id) > 0),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints(id),
    revision bigint NOT NULL CHECK (revision > 0),
    state text NOT NULL CHECK (state IN ('active', 'superseded')),
    created_at timestamptz NOT NULL,
    superseded_at timestamptz,
    CHECK ((state = 'superseded') = (superseded_at IS NOT NULL)),
    UNIQUE (provider_configuration_id, external_device_id, revision)
);

CREATE UNIQUE INDEX external_device_metadata_owner_bindings_one_active
    ON external_device_metadata_owner_bindings (provider_configuration_id, external_device_id)
    WHERE state = 'active';
CREATE UNIQUE INDEX external_device_metadata_owner_bindings_one_endpoint
    ON external_device_metadata_owner_bindings (provider_configuration_id, endpoint_id)
    WHERE state = 'active';

REVOKE ALL ON external_device_metadata_provider_configurations,
    external_device_metadata_sync_runs, external_device_metadata_snapshots,
    external_device_metadata_records, external_device_metadata_correlations,
    external_device_metadata_owner_bindings FROM PUBLIC;
GRANT SELECT, INSERT ON external_device_metadata_provider_configurations TO brewmdm_app;
GRANT UPDATE (enabled, revision, current_snapshot_id, updated_at)
    ON external_device_metadata_provider_configurations TO brewmdm_app;
GRANT SELECT, INSERT ON external_device_metadata_sync_runs,
    external_device_metadata_snapshots, external_device_metadata_records,
    external_device_metadata_correlations, external_device_metadata_owner_bindings TO brewmdm_app;
GRANT UPDATE (snapshot_id) ON external_device_metadata_sync_runs TO brewmdm_app;
