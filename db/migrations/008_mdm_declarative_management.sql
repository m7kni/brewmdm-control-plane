-- brewmdm-migration: 008
-- from-digest: eea320b2405e00f7039fcc20e862c0ceb0b57a8e89e7ac2a284b16cc5675e4fa
-- to-digest: dd7b26f64a570418281e5d33f99d9888a4885747efa028088824d97171c53aee
CREATE TABLE mdm_declarations (
    id uuid PRIMARY KEY,
    declaration_class text NOT NULL CHECK (declaration_class IN ('configuration', 'activation', 'asset', 'management')),
    declaration_type varchar(255) NOT NULL,
    identifier varchar(255) NOT NULL UNIQUE CHECK (identifier !~ E'[\\x01-\\x1F\\x7F]'),
    current_revision_id uuid,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE INDEX mdm_declarations_declaration_type_idx ON mdm_declarations (declaration_type);

CREATE TABLE mdm_declaration_revisions (
    id uuid PRIMARY KEY,
    declaration_id uuid NOT NULL REFERENCES mdm_declarations(id) ON DELETE CASCADE,
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
    payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
    server_token text NOT NULL CHECK (octet_length(server_token) = 64),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (id, declaration_id),
    UNIQUE (declaration_id, payload_digest)
);

CREATE INDEX mdm_declaration_revisions_declaration_created_idx
    ON mdm_declaration_revisions (declaration_id, created_at DESC);

ALTER TABLE mdm_declarations
    ADD CONSTRAINT mdm_declarations_current_revision_id_fkey
    FOREIGN KEY (current_revision_id, id) REFERENCES mdm_declaration_revisions(id, declaration_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE FUNCTION mdm_declaration_revision_derive_tokens()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    declaration_type_value varchar(255);
    identifier_value varchar(255);
BEGIN
    SELECT declaration_type, identifier
    INTO declaration_type_value, identifier_value
    FROM public.mdm_declarations
    WHERE id = NEW.declaration_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'declaration % does not exist', NEW.declaration_id;
    END IF;

    NEW.payload_digest := sha256(convert_to(NEW.payload::text, 'UTF8'));
    NEW.server_token := encode(
        sha256(
            convert_to(
                'brewmdm.ddm.server-token.v1' || chr(31) || declaration_type_value || chr(31) || identifier_value || chr(31),
                'UTF8'
            ) || convert_to(NEW.payload::text, 'UTF8')
        ),
        'hex'
    );
    RETURN NEW;
END;
$$;

CREATE FUNCTION mdm_declaration_revision_reject_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'mdm declaration revisions are append-only';
END;
$$;

REVOKE ALL ON FUNCTION mdm_declaration_revision_derive_tokens() FROM PUBLIC;
REVOKE ALL ON FUNCTION mdm_declaration_revision_reject_mutation() FROM PUBLIC;

CREATE TRIGGER mdm_declaration_revisions_derive_tokens
BEFORE INSERT ON mdm_declaration_revisions
FOR EACH ROW EXECUTE FUNCTION mdm_declaration_revision_derive_tokens();

CREATE TRIGGER mdm_declaration_revisions_reject_mutation
BEFORE UPDATE OR DELETE ON mdm_declaration_revisions
FOR EACH ROW EXECUTE FUNCTION mdm_declaration_revision_reject_mutation();

REVOKE ALL ON mdm_declarations, mdm_declaration_revisions FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_declarations, mdm_declaration_revisions TO brewmdm_app;
GRANT UPDATE (current_revision_id, updated_at) ON mdm_declarations TO brewmdm_app;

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

CREATE TABLE mdm_declaration_assets (
    declaration_id uuid PRIMARY KEY REFERENCES mdm_declarations(id) ON DELETE CASCADE,
    content_type varchar(255) NOT NULL,
    content bytea NOT NULL CHECK (octet_length(content) > 0),
    content_length bigint NOT NULL CHECK (content_length = octet_length(content)),
    content_sha256 bytea NOT NULL CHECK (octet_length(content_sha256) = 32 AND content_sha256 = sha256(content)),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

REVOKE ALL ON mdm_declaration_assets FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_declaration_assets TO brewmdm_app;
