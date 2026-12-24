-- brewmdm-migration: 001
-- from-digest: f6e24e7ef0f6535679d56626950a055cc604fb6789d17432af7557359c617ff9
-- to-digest: d76458755033de26d7f16f64458367932dbd035a9faa794c39631b7002068908
CREATE TABLE brewmdm_schema_migrations (
    id text PRIMARY KEY CHECK (id ~ '^[0-9]{3}$'),
    from_digest text NOT NULL UNIQUE CHECK (from_digest ~ '^[0-9a-f]{64}$'),
    to_digest text NOT NULL UNIQUE CHECK (to_digest ~ '^[0-9a-f]{64}$'),
    content_digest text NOT NULL UNIQUE CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (from_digest <> to_digest)
);

REVOKE ALL ON brewmdm_schema_migrations FROM PUBLIC;
