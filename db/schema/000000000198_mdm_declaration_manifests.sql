CREATE TABLE mdm_enrolment_declaration_manifests (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    declarations_token text NOT NULL CHECK (octet_length(declarations_token) BETWEEN 1 AND 256),
    manifest jsonb NOT NULL,
    manifest_generation bigint NOT NULL CHECK (manifest_generation > 0),
    computed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE mdm_enrolment_declarative_state (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    enabled_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    enabled_by text NOT NULL CHECK (length(enabled_by) > 0)
);

CREATE TABLE mdm_declaration_status_reports (
    id uuid PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    report jsonb NOT NULL,
    report_digest bytea NOT NULL CHECK (octet_length(report_digest) = 32),
    received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (enrolment_id, report_digest)
);

CREATE INDEX mdm_declaration_status_reports_enrolment_received_idx
    ON mdm_declaration_status_reports (enrolment_id, received_at DESC);

REVOKE ALL ON mdm_enrolment_declaration_manifests, mdm_enrolment_declarative_state,
    mdm_declaration_status_reports FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_enrolment_declaration_manifests, mdm_enrolment_declarative_state,
    mdm_declaration_status_reports TO brewmdm_app;
GRANT UPDATE (declarations_token, manifest, manifest_generation, computed_at)
    ON mdm_enrolment_declaration_manifests TO brewmdm_app;
