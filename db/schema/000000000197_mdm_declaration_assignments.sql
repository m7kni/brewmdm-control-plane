CREATE TABLE mdm_declaration_assignments (
    id uuid PRIMARY KEY,
    declaration_id uuid NOT NULL REFERENCES mdm_declarations(id) ON DELETE CASCADE,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (declaration_id, enrolment_id)
);

CREATE INDEX mdm_declaration_assignments_enrolment_idx
    ON mdm_declaration_assignments (enrolment_id);

REVOKE ALL ON mdm_declaration_assignments FROM PUBLIC;
GRANT SELECT, INSERT, DELETE ON mdm_declaration_assignments TO brewmdm_app;
