-- brewmdm-migration: 255
-- from-digest: 2910d29b95ecbe25726f5e5f3a4f2b4b87a2b23709803351f26a172451b05d10
-- to-digest: 6890e6c2081f943852af282c790002b8bb41378dd2e7e23ab7528f7ab2461d3c
ALTER TABLE public.mdm_return_to_service_plans
    ALTER COLUMN approved_session_id DROP NOT NULL,
    ADD COLUMN approved_agent_use_id uuid
        REFERENCES public.api_token_audit_events(id) ON UPDATE NO ACTION ON DELETE RESTRICT,
    ADD CONSTRAINT mdm_return_to_service_plans_one_approval
        CHECK (num_nonnulls(approved_session_id, approved_agent_use_id) = 1);

ALTER TABLE public.mdm_profiles DROP CONSTRAINT mdm_profiles_source_check;
ALTER TABLE public.mdm_profiles ADD CONSTRAINT mdm_profiles_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault', 'layer_compiled', 'editor_sysext', 'patcher_publication'));
ALTER TABLE public.mdm_profile_deliveries DROP CONSTRAINT mdm_profile_deliveries_source_check;
ALTER TABLE public.mdm_profile_deliveries ADD CONSTRAINT mdm_profile_deliveries_source_check
    CHECK (source IN ('raw_upload', 'editor_pppc', 'editor_filevault', 'layer_compiled', 'editor_sysext', 'patcher_publication'));
ALTER TABLE public.mdm_profile_assignments DROP CONSTRAINT mdm_profile_assignments_owner_check;
ALTER TABLE public.mdm_profile_assignments ADD CONSTRAINT mdm_profile_assignments_owner_check
    CHECK (owner IN ('direct', 'layer', 'patcher') AND
           (owner <> 'patcher' OR (presentation = 'automatic' AND
            profile_identifier LIKE 'com.brewmdm.third-party-patcher.%')));
ALTER TABLE public.mdm_profile_intent_receipts
    ADD COLUMN patcher_publication bigint REFERENCES public.third_party_patcher_profile_publications(publication),
    DROP CONSTRAINT mdm_profile_intent_receipts_authority_check,
    DROP CONSTRAINT mdm_profile_intent_receipts_layer_actor_check;
ALTER TABLE public.mdm_profile_intent_receipts
    ADD CONSTRAINT mdm_profile_intent_receipts_authority_check CHECK (
        authority IN ('operations.create', 'native_owner', 'layer_composition', 'patcher_rollout')
        AND ((authority = 'patcher_rollout') = (patcher_publication IS NOT NULL))
    ),
    ADD CONSTRAINT mdm_profile_intent_receipts_layer_actor_check CHECK (
        (authority = 'layer_composition' AND actor_user_id IS NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NOT NULL AND agent_use_id IS NULL)
        OR (authority IN ('operations.create', 'native_owner') AND actor_user_id IS NOT NULL AND actor_session_id IS NOT NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NULL)
        OR (authority = 'operations.create' AND actor_user_id IS NOT NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NOT NULL
            AND (desired_present OR desired_profile_id IS NULL))
        OR (authority = 'patcher_rollout' AND actor_user_id IS NULL AND actor_session_id IS NULL
            AND layer_evaluation_id IS NULL AND agent_use_id IS NULL AND presentation = 'automatic'
            AND desired_present AND desired_profile_id IS NOT NULL)
    );

CREATE TABLE public.mdm_declaration_dispatches (
    assignment_id uuid NOT NULL REFERENCES public.mdm_declaration_assignments(id) ON DELETE CASCADE,
    revision_id uuid NOT NULL REFERENCES public.mdm_declaration_revisions(id),
    authentication_generation uuid NOT NULL,
    sent_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (assignment_id, revision_id, authentication_generation)
);
REVOKE ALL ON public.mdm_declaration_dispatches FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE (sent_at) ON public.mdm_declaration_dispatches TO brewmdm_app;

-- Keep the declaration behind any dispatched revision out of both scans.
-- Relying on its foreign key alone spends a slot on a candidate we cannot retire.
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
    IF p_role IS NULL OR (p_role NOT IN ('laptop', 'server', 'ios') AND NOT public.mdm_update_latest_is_group(p_role)) OR p_limit IS NULL OR p_limit < 1 THEN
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
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id AND dr.declaration_id = d.id
              WHERE dr.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_apps_books_installs x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_asset_revisions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_declaration_dispatches x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id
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
          AND NOT EXISTS (SELECT 1 FROM public.mdm_apps_books_installs x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (SELECT 1 FROM public.mdm_declaration_asset_revisions x WHERE x.declaration_id = d.id)
          AND NOT EXISTS (
              SELECT 1 FROM public.mdm_declaration_dispatches x
              JOIN public.mdm_declaration_revisions dr ON dr.id = x.revision_id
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
