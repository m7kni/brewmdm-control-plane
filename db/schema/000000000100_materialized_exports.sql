-- Materialized fleet-inventory exports are immutable artifacts.  The source
-- timestamp and each row's observation identifier make a downloaded artifact
-- self-describing even after current inventory advances.
CREATE TABLE materialized_export_jobs (
    id uuid PRIMARY KEY,
    created_by_user_id uuid NOT NULL REFERENCES users(id),
    idempotency_digest bytea NOT NULL CHECK (octet_length(idempotency_digest) = 32),
    model text NOT NULL CHECK (model IN ('devices', 'installed-packages', 'package-rollups', 'licences', 'operations-outcomes', 'policy-revisions', 'vulnerability-findings')),
    source_at timestamptz NOT NULL,
    row_count bigint NOT NULL CHECK (row_count >= 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    UNIQUE (created_by_user_id, idempotency_digest)
);

CREATE TABLE materialized_export_audit_events (
    export_id uuid PRIMARY KEY REFERENCES materialized_export_jobs(id) ON DELETE CASCADE,
    actor_user_id uuid NOT NULL REFERENCES users(id),
    model text NOT NULL,
    filter_json jsonb NOT NULL CHECK (filter_json = '{}'::jsonb),
    row_count bigint NOT NULL CHECK (row_count >= 0),
    occurred_at timestamptz NOT NULL
);

CREATE TABLE materialized_export_artifacts (
    export_id uuid NOT NULL REFERENCES materialized_export_jobs(id) ON DELETE CASCADE,
    format text NOT NULL CHECK (format IN ('json', 'csv')),
    content_digest bytea NOT NULL CHECK (octet_length(content_digest) = 32),
    content bytea NOT NULL CHECK (octet_length(content) > 0),
    PRIMARY KEY (export_id, format),
    UNIQUE (export_id, format, content_digest)
);

CREATE INDEX materialized_export_jobs_expiry_idx
    ON materialized_export_jobs (expires_at, id);

REVOKE ALL ON materialized_export_jobs, materialized_export_artifacts, materialized_export_audit_events FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON materialized_export_jobs, materialized_export_artifacts, materialized_export_audit_events TO brewmdm_app;
