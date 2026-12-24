-- Revisioned static endpoint groups. The mutable group row is only the current
-- projection; revisions and their complete memberships are append-only facts.
CREATE TABLE device_groups (
    id uuid PRIMARY KEY,
    name text NOT NULL CHECK (length(name) > 0),
    description text,
    current_revision bigint NOT NULL DEFAULT 0 CHECK (current_revision >= 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    CHECK (updated_at >= created_at)
);

CREATE TABLE device_group_revisions (
    group_id uuid NOT NULL REFERENCES device_groups (id),
    revision bigint NOT NULL CHECK (revision > 0),
    name_snapshot text NOT NULL CHECK (length(name_snapshot) > 0),
    description_snapshot text,
    membership_digest bytea NOT NULL CHECK (octet_length(membership_digest) = 32),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    PRIMARY KEY (group_id, revision)
);

ALTER TABLE device_groups
    ADD CONSTRAINT device_groups_current_revision_fkey
    FOREIGN KEY (id, current_revision)
    REFERENCES device_group_revisions (group_id, revision)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE device_group_memberships (
    group_id uuid NOT NULL,
    revision bigint NOT NULL,
    endpoint_id uuid NOT NULL REFERENCES managed_endpoints (id),
    PRIMARY KEY (group_id, revision, endpoint_id),
    FOREIGN KEY (group_id, revision)
        REFERENCES device_group_revisions (group_id, revision)
);

CREATE TABLE device_group_mutation_receipts (
    idempotency_digest bytea PRIMARY KEY CHECK (octet_length(idempotency_digest) = 32),
    request_fingerprint bytea NOT NULL CHECK (octet_length(request_fingerprint) = 32),
    action text NOT NULL CHECK (action IN ('create', 'revise')),
    group_id uuid NOT NULL REFERENCES device_groups (id),
    revision bigint NOT NULL,
    created_at timestamptz NOT NULL,
    FOREIGN KEY (group_id, revision)
        REFERENCES device_group_revisions (group_id, revision)
);

-- Operations retain the exact group revision that selected their already
-- frozen endpoint set. This is provenance only; delivery never re-resolves it.
CREATE TABLE operation_device_group_provenance (
    operation_id uuid PRIMARY KEY REFERENCES operations (id) ON DELETE CASCADE,
    group_id uuid NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    name_snapshot text NOT NULL CHECK (length(name_snapshot) > 0),
    membership_digest bytea NOT NULL CHECK (octet_length(membership_digest) = 32),
    membership_count bigint NOT NULL CHECK (membership_count > 0),
    FOREIGN KEY (group_id, revision)
        REFERENCES device_group_revisions (group_id, revision)
);

CREATE UNIQUE INDEX device_groups_name_unique_idx
    ON device_groups (lower(name));

CREATE INDEX device_groups_name_search_idx
    ON device_groups (lower(name), id);

CREATE INDEX device_group_memberships_endpoint_idx
    ON device_group_memberships (endpoint_id, group_id, revision);

REVOKE ALL ON device_groups, device_group_revisions, device_group_memberships, device_group_mutation_receipts, operation_device_group_provenance FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (name, description, current_revision, updated_at) ON device_groups TO brewmdm_app;
GRANT SELECT, INSERT ON device_group_revisions, device_group_memberships, device_group_mutation_receipts TO brewmdm_app;
GRANT SELECT, INSERT ON operation_device_group_provenance TO brewmdm_app;
