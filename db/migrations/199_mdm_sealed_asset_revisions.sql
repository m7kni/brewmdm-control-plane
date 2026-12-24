-- brewmdm-migration: 199
-- from-digest: 560d988410bb32d9e1a79c43c0bf34542bd4df78122a503b86fd8f7fdbc5d3c3
-- to-digest: f4b198d4a168609d1466f68c08c9589bb6a3c59fdea8c5428d77f1f3022ba18f

CREATE TABLE mdm_sealed_asset_revisions (
    revision_id uuid PRIMARY KEY,
    declaration_id uuid NOT NULL,
    content_type varchar(255) NOT NULL CHECK (content_type <> ''),
    reference_payload jsonb NOT NULL CHECK (jsonb_typeof(reference_payload) = 'object'),
    content_nonce bytea NOT NULL CHECK (octet_length(content_nonce) = 12),
    content_ciphertext bytea NOT NULL CHECK (octet_length(content_ciphertext) > 0),
    content_tag bytea NOT NULL CHECK (octet_length(content_tag) = 16),
    content_sha256 bytea GENERATED ALWAYS AS (sha256(content_ciphertext)) STORED,
    wrapping_key_version bigint NOT NULL CHECK (wrapping_key_version BETWEEN 1 AND 4294967295),
    key_nonce bytea NOT NULL CHECK (octet_length(key_nonce) = 12),
    key_ciphertext bytea NOT NULL CHECK (octet_length(key_ciphertext) = 32),
    key_tag bytea NOT NULL CHECK (octet_length(key_tag) = 16),
    FOREIGN KEY (revision_id, declaration_id) REFERENCES mdm_declaration_revisions (id, declaration_id)
);

CREATE TABLE mdm_sealed_asset_issues (
    revision_id uuid NOT NULL REFERENCES mdm_sealed_asset_revisions (revision_id),
    assignment_id uuid NOT NULL REFERENCES mdm_declaration_assignments (id) ON DELETE CASCADE,
    certificate_sha256 bytea NOT NULL CHECK (octet_length(certificate_sha256) = 32),
    authentication_generation uuid NOT NULL CHECK (authentication_generation <> '00000000-0000-0000-0000-000000000000'),
    PRIMARY KEY (revision_id, assignment_id, certificate_sha256, authentication_generation)
);

CREATE INDEX mdm_sealed_asset_issues_assignment_idx ON mdm_sealed_asset_issues (assignment_id);

-- The existing asset role does not get SELECT on the device table. Only this
-- equality decision is needed by the authorised asset read.
CREATE FUNCTION mdm_asset_generation_matches(channel_id text, issued_generation uuid)
RETURNS boolean
LANGUAGE sql STABLE STRICT SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    SELECT EXISTS (
        SELECT 1 FROM public.mdm_devices device
        WHERE device.device_channel_id = channel_id
          AND device.authentication_generation = issued_generation
          AND issued_generation <> '00000000-0000-0000-0000-000000000000'::uuid
    )
$$;

CREATE TABLE mdm_sealed_asset_save_receipts (
    receipt_id bytea PRIMARY KEY CHECK (octet_length(receipt_id) = 32),
    revision_id uuid NOT NULL UNIQUE REFERENCES mdm_sealed_asset_revisions (revision_id),
    actor_user_id uuid NOT NULL REFERENCES users (id),
    request_mac bytea NOT NULL CHECK (octet_length(request_mac) = 32)
);

REVOKE ALL ON FUNCTION mdm_asset_generation_matches(text, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION mdm_asset_generation_matches(text, uuid) TO brewmdm_mdm_assets;
REVOKE ALL ON mdm_sealed_asset_revisions, mdm_sealed_asset_issues, mdm_sealed_asset_save_receipts FROM PUBLIC;
GRANT INSERT ON mdm_sealed_asset_save_receipts TO brewmdm_app;
GRANT SELECT, INSERT ON mdm_sealed_asset_revisions, mdm_sealed_asset_issues TO brewmdm_app;
GRANT UPDATE (wrapping_key_version, key_nonce, key_ciphertext, key_tag) ON mdm_sealed_asset_revisions TO brewmdm_app;
GRANT SELECT ON mdm_sealed_asset_revisions, mdm_sealed_asset_issues TO brewmdm_mdm_assets;

-- Keep declarations with any sealed revision out of both retirement scans.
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
