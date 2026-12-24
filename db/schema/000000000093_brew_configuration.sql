-- Immutable, closed-vocabulary Homebrew configuration documents. A document
-- may address the fleet or one immutable saved-group revision; endpoint
-- resolution always prefers an exact saved-group revision over the fleet.
CREATE TABLE brew_configuration_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    current_revision bigint NOT NULL DEFAULT 0 CHECK (current_revision >= 0)
);
INSERT INTO brew_configuration_state (singleton) VALUES (true);

CREATE TABLE brew_configuration_sets (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL UNIQUE CHECK (revision > 0),
    target_group_id uuid,
    target_group_revision bigint,
    canonical_document bytea NOT NULL CHECK (octet_length(canonical_document) > 0),
    document_digest bytea NOT NULL CHECK (octet_length(document_digest) = 32),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL,
    UNIQUE (revision, id),
    CHECK ((target_group_id IS NULL) = (target_group_revision IS NULL)),
    FOREIGN KEY (target_group_id, target_group_revision)
        REFERENCES device_group_revisions (group_id, revision)
);
CREATE INDEX brew_configuration_sets_target_revision_idx
    ON brew_configuration_sets (target_group_id, target_group_revision, revision DESC);

-- Receipt and applied state deliberately remain separate: acknowledgement is
-- proof that an endpoint received the selected document, never proof that it
-- projected it atomically into its Homebrew invocation environment.
CREATE TABLE brew_configuration_endpoint_state (
    endpoint_id uuid PRIMARY KEY REFERENCES managed_endpoints (id),
    acknowledged_revision bigint CHECK (acknowledged_revision > 0),
    acknowledged_digest bytea CHECK (octet_length(acknowledged_digest) = 32),
    acknowledged_at timestamptz,
    effective_revision bigint CHECK (effective_revision > 0),
    effective_document bytea CHECK (octet_length(effective_document) > 0),
    effective_digest bytea CHECK (octet_length(effective_digest) = 32),
    effective_at timestamptz,
    CHECK ((acknowledged_revision IS NULL) = (acknowledged_digest IS NULL)),
    CHECK ((acknowledged_revision IS NULL) = (acknowledged_at IS NULL)),
    CHECK ((effective_revision IS NULL) = (effective_document IS NULL)),
    CHECK ((effective_revision IS NULL) = (effective_digest IS NULL)),
    CHECK ((effective_revision IS NULL) = (effective_at IS NULL))
);

REVOKE ALL ON brew_configuration_state, brew_configuration_sets, brew_configuration_endpoint_state FROM PUBLIC;
GRANT SELECT, UPDATE (current_revision) ON brew_configuration_state TO brewmdm_app;
GRANT SELECT, INSERT ON brew_configuration_sets TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (acknowledged_revision, acknowledged_digest, acknowledged_at, effective_revision, effective_document, effective_digest, effective_at) ON brew_configuration_endpoint_state TO brewmdm_app;
