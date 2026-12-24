-- Brewfiles preserve author-owned source and compile only through the existing
-- signed policy-baseline path. Target membership is pinned to an immutable
-- group revision so an audit record never changes meaning after authoring.
CREATE TABLE brewfiles (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (name <> ''),
    source bytea NOT NULL CHECK (octet_length(source) > 0),
    source_digest bytea NOT NULL CHECK (octet_length(source_digest) = 32),
    authoritative boolean NOT NULL DEFAULT false,
    target_group_id uuid,
    target_group_revision bigint,
    compiled_policy_revision bigint REFERENCES policy_baselines (revision),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL CHECK (updated_at >= created_at),
    CHECK ((target_group_id IS NULL) = (target_group_revision IS NULL)),
    FOREIGN KEY (target_group_id, target_group_revision) REFERENCES device_group_revisions (group_id, revision)
);
CREATE TABLE brewfile_execution_history (
    id uuid PRIMARY KEY,
    brewfile_id uuid NOT NULL REFERENCES brewfiles (id),
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    policy_revision bigint NOT NULL REFERENCES policy_baselines (revision),
    event text NOT NULL CHECK (event IN ('policy-published')),
    recorded_at timestamptz NOT NULL,
    UNIQUE (brewfile_id, endpoint_id, policy_revision, event)
);
CREATE INDEX brewfiles_target_group_idx ON brewfiles (target_group_id, target_group_revision);
CREATE INDEX brewfile_execution_history_brewfile_idx ON brewfile_execution_history (brewfile_id, recorded_at DESC);
REVOKE ALL ON brewfiles, brewfile_execution_history FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (name, source, source_digest, authoritative, target_group_id, target_group_revision, compiled_policy_revision, updated_at) ON brewfiles TO brewmdm_app;
GRANT SELECT, INSERT ON brewfile_execution_history TO brewmdm_app;
