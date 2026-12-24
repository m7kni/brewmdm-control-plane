-- Raw audit evidence exports are deliberately separate from read-model
-- exports. The persisted scope and bound make every artifact's disclosure
-- boundary independently reviewable.
CREATE TABLE audit_export_artifacts (
    id uuid PRIMARY KEY,
    requested_by_user_id uuid NOT NULL REFERENCES users(id),
    format text NOT NULL CHECK (format IN ('json', 'csv')),
    applied_scope jsonb NOT NULL CHECK (jsonb_typeof(applied_scope) = 'object'),
    maximum_rows bigint NOT NULL CHECK (maximum_rows > 0),
    row_count bigint NOT NULL CHECK (row_count >= 0 AND row_count <= maximum_rows),
    truncated boolean NOT NULL,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    content bytea NOT NULL CHECK (octet_length(content) > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
    CHECK (NOT truncated OR row_count = maximum_rows)
);

-- A bulk read of the audit log is itself security evidence. This receipt is
-- payload-free and survives independently until the database's audit
-- retention policy removes it.
CREATE TABLE audit_export_bulk_reads (
    id uuid PRIMARY KEY,
    artifact_id uuid NOT NULL UNIQUE REFERENCES audit_export_artifacts(id),
    actor_user_id uuid NOT NULL REFERENCES users(id),
    applied_scope jsonb NOT NULL CHECK (jsonb_typeof(applied_scope) = 'object'),
    maximum_rows bigint NOT NULL CHECK (maximum_rows > 0),
    row_count bigint NOT NULL CHECK (row_count >= 0 AND row_count <= maximum_rows),
    truncated boolean NOT NULL,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    occurred_at timestamptz NOT NULL,
    CHECK (NOT truncated OR row_count = maximum_rows)
);

CREATE INDEX audit_export_artifacts_expiry_idx ON audit_export_artifacts (expires_at, id);
CREATE INDEX audit_export_bulk_reads_occurred_idx ON audit_export_bulk_reads (occurred_at, id);

REVOKE ALL ON audit_export_artifacts, audit_export_bulk_reads FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON audit_export_artifacts TO brewmdm_app;
GRANT SELECT, INSERT ON audit_export_bulk_reads TO brewmdm_app;
