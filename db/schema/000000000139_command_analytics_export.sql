-- Command analytics is a distinct bounded export model. These records retain
-- the immutable artifact and its bulk-read receipt together for one day; they
-- deliberately do not widen the completed materialized fleet-export models.
CREATE TABLE command_analytics_export_artifacts (
    id uuid PRIMARY KEY,
    requested_by_user_id uuid NOT NULL REFERENCES users(id),
    format text NOT NULL CHECK (format IN ('json', 'csv')),
    applied_scope jsonb NOT NULL,
    maximum_rows integer NOT NULL CHECK (maximum_rows > 0),
    row_count integer NOT NULL CHECK (row_count >= 0 AND row_count <= maximum_rows),
    truncated boolean NOT NULL,
    source_truncated boolean NOT NULL,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    content bytea NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at)
);

CREATE TABLE command_analytics_export_bulk_reads (
    id uuid PRIMARY KEY,
    artifact_id uuid NOT NULL UNIQUE REFERENCES command_analytics_export_artifacts(id) ON DELETE CASCADE,
    actor_user_id uuid NOT NULL REFERENCES users(id),
    applied_scope jsonb NOT NULL,
    maximum_rows integer NOT NULL CHECK (maximum_rows > 0),
    row_count integer NOT NULL CHECK (row_count >= 0 AND row_count <= maximum_rows),
    truncated boolean NOT NULL,
    source_truncated boolean NOT NULL,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    occurred_at timestamptz NOT NULL
);

CREATE INDEX command_analytics_export_artifacts_expiry_idx
    ON command_analytics_export_artifacts (expires_at, id);

REVOKE ALL ON command_analytics_export_artifacts, command_analytics_export_bulk_reads FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON command_analytics_export_artifacts, command_analytics_export_bulk_reads TO brewmdm_app;
