-- The query result projection is deliberately path-addressed rather than a
-- second device model. It contains only the allowlisted fields accepted by
-- the command result writer.
CREATE TABLE mdm_inventory_facts (
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    command_id uuid NOT NULL REFERENCES mdm_commands(id) ON DELETE RESTRICT,
    request_type text NOT NULL CHECK (length(request_type) > 0),
    path text NOT NULL CHECK (length(path) > 0),
    value jsonb NOT NULL,
    observed_at timestamptz NOT NULL,
    PRIMARY KEY (enrolment_id, path),
    CHECK (path LIKE request_type || '/%')
);

CREATE INDEX mdm_inventory_facts_enrolment_request_idx
    ON mdm_inventory_facts (enrolment_id, request_type, observed_at DESC);

REVOKE ALL ON mdm_inventory_facts FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_inventory_facts TO brewmdm_app;

-- The profile issuer is the authority for this mask. It is intentionally not
-- read from an MDM reply or the legacy enrolment JSON field.
CREATE TABLE mdm_issued_access_rights (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    rights_mask bigint NOT NULL CHECK (rights_mask >= 0),
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON mdm_issued_access_rights FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_issued_access_rights TO brewmdm_app;
