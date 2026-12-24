-- Visibility-only version locks preserve signed desired-state metadata. They
-- never store bottle bytes, artifact closures, or any enforcement decision.
CREATE TABLE version_lock_manifests (
    manifest_id uuid PRIMARY KEY,
    brewfile_id uuid NOT NULL REFERENCES brewfiles (id),
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32),
    snapshot_id text NOT NULL CHECK (snapshot_id <> ''),
    manifest_digest bytea NOT NULL UNIQUE CHECK (octet_length(manifest_digest) = 32),
    canonical_document bytea NOT NULL CHECK (octet_length(canonical_document) > 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL
);
CREATE TABLE version_lock_promotion_diffs (
    id uuid PRIMARY KEY,
    from_manifest_digest bytea NOT NULL CHECK (octet_length(from_manifest_digest) = 32),
    to_manifest_digest bytea NOT NULL CHECK (octet_length(to_manifest_digest) = 32),
    canonical_diff jsonb NOT NULL CHECK (jsonb_typeof(canonical_diff) = 'object'),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    UNIQUE (from_manifest_digest, to_manifest_digest)
);
CREATE TABLE version_lock_assignments (
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    manifest_digest bytea NOT NULL REFERENCES version_lock_manifests (manifest_digest),
    snapshot_id text NOT NULL CHECK (snapshot_id <> ''),
    signed_assignment bytea NOT NULL CHECK (octet_length(signed_assignment) > 0),
    assigned_at timestamptz NOT NULL,
    PRIMARY KEY (endpoint_id, effective_revision)
);
CREATE TABLE version_lock_application_receipts (
    receipt_id uuid PRIMARY KEY,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id) ON DELETE CASCADE,
    effective_revision bigint NOT NULL CHECK (effective_revision > 0),
    manifest_digest bytea NOT NULL CHECK (octet_length(manifest_digest) = 32),
    outcome text NOT NULL CHECK (outcome IN ('applied', 'refused', 'failed')),
    occurred_at timestamptz NOT NULL,
    received_at timestamptz NOT NULL
);
CREATE INDEX version_lock_assignments_endpoint_idx ON version_lock_assignments (endpoint_id, effective_revision DESC);
CREATE INDEX version_lock_receipts_endpoint_idx ON version_lock_application_receipts (endpoint_id, effective_revision DESC, received_at DESC);
REVOKE ALL ON version_lock_manifests, version_lock_promotion_diffs, version_lock_assignments, version_lock_application_receipts FROM PUBLIC;
GRANT SELECT, INSERT ON version_lock_manifests, version_lock_promotion_diffs, version_lock_assignments, version_lock_application_receipts TO brewmdm_app;
