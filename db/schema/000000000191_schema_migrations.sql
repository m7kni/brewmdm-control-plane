CREATE TABLE brewmdm_schema_migrations (
    id text PRIMARY KEY CHECK (id ~ '^[0-9]{3}$'),
    from_digest text NOT NULL UNIQUE CHECK (from_digest ~ '^[0-9a-f]{64}$'),
    to_digest text NOT NULL UNIQUE CHECK (to_digest ~ '^[0-9a-f]{64}$'),
    content_digest text NOT NULL UNIQUE CHECK (content_digest ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (from_digest <> to_digest)
);

REVOKE ALL ON brewmdm_schema_migrations FROM PUBLIC;
