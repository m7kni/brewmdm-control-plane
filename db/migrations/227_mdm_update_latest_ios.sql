-- brewmdm-migration: 227
-- from-digest: 54473627c3aab4622124ee2638282b103c52ad013584a0fe31ead2d49a3f5f18
-- to-digest: bdab831d7ab436bb219274db80515c651374be174721b1d9143ad051e270d9cb

-- Store an independent enforce-latest intent for supervised iPhone and iPad.
-- Mac profile classifications remain unchanged.
ALTER TABLE mdm_update_latest_intents DROP CONSTRAINT mdm_update_latest_intents_role_check;
ALTER TABLE mdm_update_latest_intents ADD CONSTRAINT mdm_update_latest_intents_role_check
    CHECK (role IN ('laptop', 'server', 'ios'));

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_update_latest_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_update_latest_check CHECK (
    event_type NOT IN ('mdm.update-latest.intent-set', 'mdm.update-latest.hold-acknowledged') OR ((
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL AND subject_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND (data -> 'schemaVersion') = '1'::jsonb
        AND jsonb_typeof(data -> 'role') = 'string' AND (data ->> 'role') IN ('laptop', 'server', 'ios')
        AND CASE event_type
            WHEN 'mdm.update-latest.intent-set' THEN
                (data ?& ARRAY['schemaVersion', 'role', 'delayDays', 'deadlineTime', 'majorUpgrades', 'intentRevision'])
                AND ((data - ARRAY['schemaVersion', 'role', 'delayDays', 'deadlineTime', 'majorUpgrades', 'intentRevision']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'delayDays') = 'number' AND (data ->> 'delayDays') ~ '^[0-9]{1,9}$'
                AND jsonb_typeof(data -> 'deadlineTime') = 'string' AND (data ->> 'deadlineTime') ~ '^([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$'
                AND jsonb_typeof(data -> 'majorUpgrades') = 'string' AND (data ->> 'majorUpgrades') IN ('exclude', 'include')
                AND brewmdm_filevault_positive_bigint(data -> 'intentRevision')
            WHEN 'mdm.update-latest.hold-acknowledged' THEN
                (data ?& ARRAY['schemaVersion', 'role', 'version', 'beforeDeadline', 'afterDeadline'])
                AND ((data - ARRAY['schemaVersion', 'role', 'version', 'beforeDeadline', 'afterDeadline']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'version') = 'string' AND (data ->> 'version') ~ '^[0-9]{1,4}(\.[0-9]{1,4}){0,2}$'
                AND jsonb_typeof(data -> 'beforeDeadline') = 'string' AND (data ->> 'beforeDeadline') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$'
                AND jsonb_typeof(data -> 'afterDeadline') = 'string' AND (data ->> 'afterDeadline') ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]$'
            ELSE false
        END
    ) IS TRUE)
) NOT VALID;

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_update_latest_withdrawal_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_update_latest_withdrawal_check CHECK (
    event_type <> 'mdm.update-latest.major-withdrawn' OR ((
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL AND subject_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND (data -> 'schemaVersion') = '1'::jsonb
        AND (data ?& ARRAY['schemaVersion', 'role', 'groupKey', 'deviceIds', 'resolutionRevision'])
        AND ((data - ARRAY['schemaVersion', 'role', 'groupKey', 'deviceIds', 'resolutionRevision']) = '{}'::jsonb)
        AND jsonb_typeof(data -> 'role') = 'string' AND (data ->> 'role') IN ('laptop', 'server', 'ios')
        AND jsonb_typeof(data -> 'groupKey') = 'string' AND (data ->> 'groupKey') ~ '^[0-9]+(\.[0-9]+)*$'
        AND jsonb_typeof(data -> 'deviceIds') = 'array' AND jsonb_array_length(data -> 'deviceIds') >= 1
        AND NOT jsonb_path_exists(data, '$.deviceIds[*] ? (@.type() != "string" || !(@ like_regex "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"))')
        AND brewmdm_filevault_positive_bigint(data -> 'resolutionRevision')
    ) IS TRUE)
) NOT VALID;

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
    IF p_role IS NULL OR p_role NOT IN ('laptop', 'server', 'ios') OR p_limit IS NULL OR p_limit < 1 THEN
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
