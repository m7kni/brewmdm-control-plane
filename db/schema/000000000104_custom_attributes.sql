CREATE TABLE custom_attribute_state (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    current_revision bigint NOT NULL DEFAULT 0 CHECK (current_revision >= 0)
);
INSERT INTO custom_attribute_state (singleton) VALUES (true);

CREATE TABLE custom_attribute_definition_sets (
    id uuid PRIMARY KEY,
    revision bigint NOT NULL UNIQUE CHECK (revision > 0),
    canonical_document bytea NOT NULL CHECK (octet_length(canonical_document) > 0),
    created_by_user_id uuid NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL
);

-- Values remain an inert display record. No policy, admission, trust, or
-- authorization table references this relation.
CREATE TABLE custom_attribute_values (
    device_id uuid NOT NULL REFERENCES managed_endpoints (id),
    definition_id uuid NOT NULL,
    value_type text NOT NULL CHECK (value_type IN ('string', 'integer', 'boolean', 'date-time')),
    value jsonb NOT NULL,
    collected_at timestamptz NOT NULL,
    accepted_at timestamptz NOT NULL,
    PRIMARY KEY (device_id, definition_id)
);

REVOKE ALL ON custom_attribute_state, custom_attribute_definition_sets, custom_attribute_values FROM PUBLIC;
GRANT SELECT, UPDATE (current_revision) ON custom_attribute_state TO brewmdm_app;
GRANT SELECT, INSERT ON custom_attribute_definition_sets TO brewmdm_app;
GRANT SELECT, INSERT, UPDATE (value_type, value, collected_at, accepted_at) ON custom_attribute_values TO brewmdm_app;
