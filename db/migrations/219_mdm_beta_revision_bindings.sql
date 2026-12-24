-- brewmdm-migration: 219
-- from-digest: 4c4619c7443820aa3061387b8963df5696afd933b0b2fd8ecd712a0a7275a071
-- to-digest: fa8766c8bcf8e73db9b65a8eaf9d8884f1c345c967759dc5a5b6cb6627027357

-- Private beta declaration revision binding and durable issuance custody (#2205).
-- Keep mdm_beta_private_publications opaque to brewmdm_app while allowing
-- narrow app-readable bindings to reference an exact committed receipt tuple
-- and refusing receipt drift on duplicate (choice_id, material_id) inserts.
ALTER TABLE mdm_beta_private_publications
    ADD CONSTRAINT mdm_beta_private_publications_receipt_unique
    UNIQUE (choice_id, material_id, assignment_receipt_id);

CREATE FUNCTION mdm_beta_private_publication_reject_receipt_drift()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    existing_receipt uuid;
BEGIN
    SELECT assignment_receipt_id
    INTO existing_receipt
    FROM public.mdm_beta_private_publications
    WHERE choice_id = NEW.choice_id
      AND material_id = NEW.material_id
    FOR SHARE;
    IF FOUND AND existing_receipt IS DISTINCT FROM NEW.assignment_receipt_id THEN
        RAISE EXCEPTION 'beta private publication receipt mismatch'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'mdm_beta_private_publications_receipt_immutable';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION mdm_beta_private_publication_reject_receipt_drift() FROM PUBLIC;

CREATE TRIGGER mdm_beta_private_publications_reject_receipt_drift
BEFORE INSERT ON mdm_beta_private_publications
FOR EACH ROW EXECUTE FUNCTION mdm_beta_private_publication_reject_receipt_drift();

-- App-role-readable immutable binding between a DDM declaration revision, its
-- exact beta material and publication receipt, and the device's authentication
-- generation. No secret material is stored here.
CREATE TABLE mdm_beta_revision_bindings (
    revision_id uuid NOT NULL,
    declaration_id uuid NOT NULL,
    server_token text NOT NULL CHECK (octet_length(server_token) = 64),
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id),
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'),
    choice_id uuid NOT NULL REFERENCES mdm_beta_publication_choices (id),
    material_id uuid NOT NULL REFERENCES mdm_beta_publication_material (id),
    assignment_receipt_id uuid NOT NULL,
    bound_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (revision_id, enrolment_id, authentication_generation),
    FOREIGN KEY (revision_id, declaration_id) REFERENCES mdm_declaration_revisions (id, declaration_id),
    FOREIGN KEY (choice_id, material_id, assignment_receipt_id)
        REFERENCES mdm_beta_private_publications (choice_id, material_id, assignment_receipt_id)
);

CREATE INDEX mdm_beta_revision_bindings_enrolment_idx
    ON mdm_beta_revision_bindings (enrolment_id, authentication_generation, declaration_id);

CREATE INDEX mdm_beta_revision_bindings_token_idx
    ON mdm_beta_revision_bindings (declaration_id, server_token);

CREATE FUNCTION mdm_beta_revision_binding_enforce_invariants()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    rev_token text;
    rev_payload jsonb;
    existing_revision uuid;
    existing_choice uuid;
    existing_material uuid;
    existing_receipt uuid;
BEGIN
    SELECT r.server_token, r.payload
    INTO rev_token, rev_payload
    FROM public.mdm_declaration_revisions r
    JOIN public.mdm_declarations d ON d.id = r.declaration_id
    WHERE r.id = NEW.revision_id
      AND r.declaration_id = NEW.declaration_id
      AND d.declaration_class = 'configuration'
      AND d.declaration_type = 'com.apple.configuration.softwareupdate.settings';
    IF NOT FOUND
       OR rev_token IS DISTINCT FROM NEW.server_token
       OR rev_payload IS DISTINCT FROM jsonb_build_object('PrivateBetaMaterialToken', NEW.material_id::text) THEN
        RAISE EXCEPTION 'beta revision binding does not match immutable declaration revision'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'mdm_beta_revision_bindings_revision_match';
    END IF;

    SELECT revision_id, choice_id, material_id, assignment_receipt_id
    INTO existing_revision, existing_choice, existing_material, existing_receipt
    FROM public.mdm_beta_revision_bindings
    WHERE declaration_id = NEW.declaration_id
      AND server_token = NEW.server_token
    LIMIT 1;
    IF FOUND AND (
        existing_revision IS DISTINCT FROM NEW.revision_id
        OR existing_choice IS DISTINCT FROM NEW.choice_id
        OR existing_material IS DISTINCT FROM NEW.material_id
        OR existing_receipt IS DISTINCT FROM NEW.assignment_receipt_id
    ) THEN
        RAISE EXCEPTION 'beta server token cannot resolve to different material or receipt'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'mdm_beta_revision_bindings_token_immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION mdm_beta_revision_binding_reject_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'mdm beta revision bindings are append-only';
END;
$$;

REVOKE ALL ON FUNCTION mdm_beta_revision_binding_enforce_invariants() FROM PUBLIC;
REVOKE ALL ON FUNCTION mdm_beta_revision_binding_reject_mutation() FROM PUBLIC;

CREATE TRIGGER mdm_beta_revision_bindings_enforce_invariants
BEFORE INSERT ON mdm_beta_revision_bindings
FOR EACH ROW EXECUTE FUNCTION mdm_beta_revision_binding_enforce_invariants();

CREATE TRIGGER mdm_beta_revision_bindings_reject_mutation
BEFORE UPDATE OR DELETE ON mdm_beta_revision_bindings
FOR EACH ROW EXECUTE FUNCTION mdm_beta_revision_binding_reject_mutation();

-- Durable append-only witness of each private beta declaration revision served
-- to an enrolled device in an authentication generation. Carries no secret bytes.
CREATE TABLE mdm_beta_declaration_issuances (
    issued_seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    enrolment_id uuid NOT NULL REFERENCES mdm_enrolments (id),
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'),
    declaration_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    declaration_identifier varchar(255) NOT NULL CHECK (declaration_identifier <> ''),
    server_token text NOT NULL CHECK (octet_length(server_token) = 64),
    material_id uuid NOT NULL REFERENCES mdm_beta_publication_material (id),
    assignment_receipt_id uuid NOT NULL,
    issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (revision_id, enrolment_id, authentication_generation)
        REFERENCES mdm_beta_revision_bindings (revision_id, enrolment_id, authentication_generation)
);

CREATE INDEX mdm_beta_declaration_issuances_latest_idx
    ON mdm_beta_declaration_issuances (enrolment_id, authentication_generation, declaration_identifier, issued_seq DESC);

CREATE FUNCTION mdm_beta_declaration_issuance_enforce_invariants()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
DECLARE
    bound_declaration uuid;
    bound_token text;
    bound_material uuid;
    bound_receipt uuid;
    decl_identifier varchar(255);
BEGIN
    SELECT b.declaration_id, b.server_token, b.material_id, b.assignment_receipt_id, d.identifier
    INTO bound_declaration, bound_token, bound_material, bound_receipt, decl_identifier
    FROM public.mdm_beta_revision_bindings b
    JOIN public.mdm_declarations d ON d.id = b.declaration_id
    WHERE b.revision_id = NEW.revision_id
      AND b.enrolment_id = NEW.enrolment_id
      AND b.authentication_generation = NEW.authentication_generation;
    IF NOT FOUND
       OR bound_declaration IS DISTINCT FROM NEW.declaration_id
       OR bound_token IS DISTINCT FROM NEW.server_token
       OR bound_material IS DISTINCT FROM NEW.material_id
       OR bound_receipt IS DISTINCT FROM NEW.assignment_receipt_id
       OR decl_identifier IS DISTINCT FROM NEW.declaration_identifier THEN
        RAISE EXCEPTION 'beta declaration issuance does not match revision binding'
            USING ERRCODE = '23514',
                  CONSTRAINT = 'mdm_beta_declaration_issuances_binding_match';
    END IF;
    RETURN NEW;
END;
$$;

CREATE FUNCTION mdm_beta_declaration_issuance_reject_mutation()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, pg_temp
AS $$
BEGIN
    RAISE EXCEPTION 'mdm beta declaration issuances are append-only';
END;
$$;

REVOKE ALL ON FUNCTION mdm_beta_declaration_issuance_enforce_invariants() FROM PUBLIC;
REVOKE ALL ON FUNCTION mdm_beta_declaration_issuance_reject_mutation() FROM PUBLIC;

CREATE TRIGGER mdm_beta_declaration_issuances_enforce_invariants
BEFORE INSERT ON mdm_beta_declaration_issuances
FOR EACH ROW EXECUTE FUNCTION mdm_beta_declaration_issuance_enforce_invariants();

CREATE TRIGGER mdm_beta_declaration_issuances_reject_mutation
BEFORE UPDATE OR DELETE ON mdm_beta_declaration_issuances
FOR EACH ROW EXECUTE FUNCTION mdm_beta_declaration_issuance_reject_mutation();

REVOKE ALL ON mdm_beta_revision_bindings, mdm_beta_declaration_issuances FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_beta_revision_bindings, mdm_beta_declaration_issuances TO brewmdm_app;

-- Keep declarations with any private beta revision binding out of both retirement scans.
CREATE OR REPLACE FUNCTION retire_mdm_update_latest_declarations(p_role text, p_limit integer)
RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog
AS $$
DECLARE
    candidate uuid;
    retired integer := 0;
BEGIN
    IF p_role IS NULL OR p_role NOT IN ('laptop', 'server') OR p_limit IS NULL OR p_limit < 1 THEN
        RAISE EXCEPTION 'invalid enforce-latest declaration retirement request' USING ERRCODE = '22023';
    END IF;
    -- Nothing to retire takes no lock, so a prepare with nothing superseded
    -- never refuses a concurrent publication at its fence.
    IF NOT EXISTS (
        SELECT 1
        FROM public.mdm_declarations d
        WHERE starts_with(d.identifier, 'com.brewmdm.update-latest.' || p_role || '.')
          AND d.declaration_type = 'com.apple.configuration.softwareupdate.enforcement.specific'
          AND NOT EXISTS (SELECT 1 FROM public.mdm_update_latest_group_links l WHERE l.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assignments a WHERE a.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assets x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_desired_revisions r WHERE r.body->>'declarationId' = d.id::text)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_layer_assignment_revisions lr
              JOIN public.mdm_declaration_revisions dr ON dr.id = lr.declaration_revision_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_package_deliveries x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_assignments x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_deliveries x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_route_actions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_protected_values x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_sealed_asset_revisions x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_beta_revision_bindings x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
    ) THEN
        RETURN 0;
    END IF;
    LOCK TABLE public.mdm_declarations IN ROW EXCLUSIVE MODE;
    FOR candidate IN
        SELECT d.id
        FROM public.mdm_declarations d
        WHERE starts_with(d.identifier, 'com.brewmdm.update-latest.' || p_role || '.')
          AND d.declaration_type = 'com.apple.configuration.softwareupdate.enforcement.specific'
          AND NOT EXISTS (SELECT 1 FROM public.mdm_update_latest_group_links l WHERE l.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assignments a WHERE a.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_assets x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_cohort_desired_revisions r WHERE r.body->>'declarationId' = d.id::text)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_layer_assignment_revisions lr
              JOIN public.mdm_declaration_revisions dr ON dr.id = lr.declaration_revision_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_package_deliveries x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_assignments x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_deliveries x WHERE x.profile_declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_route_actions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_profile_command_ownership x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_protected_values x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_sealed_asset_revisions x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_beta_revision_bindings x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = x.declaration_id
              WHERE dr.declaration_id = d.id)
        ORDER BY d.created_at, d.id
        LIMIT p_limit
        FOR UPDATE OF d SKIP LOCKED
    LOOP
        BEGIN
            PERFORM set_config('brewmdm.retiring_declaration', candidate::text, true);
            DELETE FROM public.mdm_declarations WHERE id = candidate;
            retired := retired + 1;
        EXCEPTION WHEN foreign_key_violation OR restrict_violation THEN
            NULL;
        END;
    END LOOP;
    PERFORM set_config('brewmdm.retiring_declaration', '', true);
    RETURN retired;
END;
$$;
