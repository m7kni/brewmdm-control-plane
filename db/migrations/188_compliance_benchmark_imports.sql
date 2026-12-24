-- brewmdm-migration: 188
-- from-digest: 9061e8385912a535b4a5598c9093548739f40aaebfc6508f7f78f1ca017f7f3c
-- to-digest: 3f7a599c8a3775fab820edb3ec4ac045965882440ee8b40df7e6f53558098ed9

-- Security benchmark imports (#370). An Owner imports one reviewed benchmark
-- revision. The row keeps the revision's canonical bytes (its identity is their
-- SHA-256), so the versioned set of configuration intents and posture bindings
-- an import brought in can always be read back, whatever later releases ship.
-- The posture checks of the import are one revision of a new compliance check
-- policy, created unassigned in the same transaction. Rows are append-only.
CREATE TABLE compliance_benchmark_imports (
    id uuid PRIMARY KEY CHECK (id <> '00000000-0000-0000-0000-000000000000'),
    baseline_id text NOT NULL CHECK (baseline_id ~ '^[a-z0-9][a-z0-9._-]{0,127}$'),
    version integer NOT NULL CHECK (version > 0),
    revision text NOT NULL CHECK (revision ~ '^sha256:[0-9a-f]{64}$'),
    canonical bytea NOT NULL CHECK (
        octet_length(canonical) BETWEEN 1 AND 1048576
        AND revision = 'sha256:' || encode(sha256(canonical), 'hex')
    ),
    check_policy_id uuid NOT NULL UNIQUE,
    check_policy_revision integer NOT NULL,
    imported_by_user_id uuid NOT NULL REFERENCES users (id),
    imported_at timestamptz NOT NULL CHECK (isfinite(imported_at)),
    UNIQUE (baseline_id, version),
    FOREIGN KEY (check_policy_id, check_policy_revision)
        REFERENCES compliance_check_policy_revisions (policy_id, revision)
);

REVOKE ALL ON compliance_benchmark_imports FROM PUBLIC;
GRANT SELECT, INSERT ON compliance_benchmark_imports TO brewmdm_app;

CREATE INDEX compliance_benchmark_imports_history_idx
    ON compliance_benchmark_imports (imported_at DESC, id DESC);

CREATE INDEX compliance_benchmark_imports_revision_idx
    ON compliance_benchmark_imports (revision, version DESC);
