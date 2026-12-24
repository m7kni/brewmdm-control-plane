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
