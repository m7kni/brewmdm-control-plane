-- brewmdm-migration: 326
-- from-digest: 016c71b3eb6cc62dc6b93474734164fcc789d934687c1d86b811aadb2d393ad7
-- to-digest: 20301d42318a8cab34d2cbb7e59a912a44cd5c20dfa5cefd0f8595b7b0c66f8e
CREATE OR REPLACE FUNCTION public.guard_patcher_files() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE
    entries jsonb;
    f jsonb;
    measured boolean := true;
BEGIN
    IF TG_TABLE_NAME='mdm_package_catalogue_revisions' THEN
        IF NOT EXISTS (SELECT 1 FROM public.mdm_package_catalogue_items i WHERE i.id=NEW.item_id
            AND (i.delivery_route='definitions')=(NEW.definition_files IS NOT NULL)
            AND (i.delivery_route<>'definitions' OR i.publisher_team_id=NEW.signer_team_id)) THEN
            RAISE EXCEPTION 'revision does not match its catalogue target' USING ERRCODE='23514';
        END IF;
        entries:=NEW.definition_files;
        IF entries IS NULL THEN RETURN NEW; END IF;
        IF entries='[]'::jsonb THEN
            RAISE EXCEPTION 'empty reviewed source tree' USING ERRCODE='23514';
        END IF;
    ELSE
        entries:=NEW.files;
        measured:=NEW.evidence_kind='file-metadata';
        IF NOT EXISTS (SELECT 1 FROM public.mdm_enterprise_application_deliveries a
            JOIN public.mdm_commands cmd ON cmd.command_uuid=a.command_uuid AND cmd.request_type='InstallEnterpriseApplication'
            JOIN public.mdm_enrolment_queue q ON q.command_id=cmd.id AND q.enrolment_id=a.enrolment_id
            JOIN public.mdm_enrolments e ON e.id=a.enrolment_id AND e.enabled AND NOT e.checked_out
            JOIN public.mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=a.patcher_generation
            JOIN public.mdm_agent_device_correlations c ON c.device_channel_id=d.device_channel_id AND c.status='verified'
            JOIN public.managed_endpoints ep ON ep.id=c.agent_device_id AND ep.status='active' AND ep.platform='macos'
            WHERE a.id=NEW.attempt_id AND a.definition_delivery_id=NEW.definition_delivery_id
              AND a.patcher_generation=NEW.authentication_generation AND q.sent_at>=a.requested_at AND q.sent_at<=NEW.observed_at
              AND c.id=NEW.correlation_id AND coalesce(c.authority_epoch,c.id)=NEW.correlation_epoch AND ep.id=NEW.endpoint_id
              AND NOT EXISTS (SELECT 1 FROM public.mdm_agent_device_correlations other
                  WHERE other.agent_device_id=ep.id AND other.id<>c.id AND other.status IN ('verified','high'))
              AND NOT EXISTS (SELECT 1 FROM public.mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)) THEN
            RAISE EXCEPTION 'file observation lacks a paired post-send attempt' USING ERRCODE='23514';
        END IF;
    END IF;
    IF jsonb_typeof(entries)<>'array' THEN
        RAISE EXCEPTION 'regular files must be an array' USING ERRCODE='23514';
    END IF;
    FOR f IN SELECT value FROM jsonb_array_elements(entries) LOOP
        IF NOT measured THEN
            IF (jsonb_typeof(f)='object' AND f-ARRAY['path','size','sha256']='{}'::jsonb
                AND jsonb_typeof(f->'path')='string' AND f->>'path'<>''
                AND f->>'path' !~ '(^/|/$|//|(^|/)[.]{1,2}(/|$)|[[:cntrl:]])'
                AND jsonb_typeof(f->'sha256')='string' AND (f->>'sha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
                AND jsonb_typeof(f->'size')='number' AND (f->>'size') COLLATE "C" ~ '^[0-9]+$') IS NOT TRUE THEN
                RAISE EXCEPTION 'invalid digest and size evidence' USING ERRCODE='23514';
            END IF;
        ELSIF (jsonb_typeof(f)='object' AND f-ARRAY['path','size','sha256','uid','gid','mode']='{}'::jsonb
            AND jsonb_typeof(f->'path')='string' AND f->>'path'<>''
            AND f->>'path' !~ '(^/|/$|//|(^|/)[.]{1,2}(/|$)|[[:cntrl:]])'
            AND jsonb_typeof(f->'sha256')='string' AND (f->>'sha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
            AND NOT EXISTS (SELECT 1 FROM unnest(ARRAY['size','uid','gid','mode']) k
                WHERE jsonb_typeof(f->k) IS DISTINCT FROM 'number' OR (f->>k) COLLATE "C" !~ '^[0-9]+$')
            AND (f->>'mode')::numeric<=4095) IS NOT TRUE THEN
            RAISE EXCEPTION 'invalid regular file metadata' USING ERRCODE='23514';
        END IF;
    END LOOP;
    -- Paths are relative to the reviewed source root. The helper is installed
    -- separately and may appear in reports, never in the definition package.
    IF TG_TABLE_NAME='mdm_package_catalogue_revisions' AND (
        NOT entries @> '[{"path":"Installomator.sh"},{"path":"fragments/functions.sh"}]'::jsonb
        -- Preserve the single-label shape. The shared package needs every
        -- reviewed label and has no room for substitutions or extra files.
        OR NOT (
            (jsonb_array_length(entries)=3 AND EXISTS (
                SELECT 1 FROM jsonb_array_elements(entries) WHERE value->>'path' ~ '^fragments/labels/[^/]+[.]sh$'))
            OR (jsonb_array_length(entries)=7 AND entries @> '[
                {"path":"fragments/labels/audacity3.sh"},
                {"path":"fragments/labels/firefoxpkg.sh"},
                {"path":"fragments/labels/googlechromepkg.sh"},
                {"path":"fragments/labels/microsoftedge.sh"},
                {"path":"fragments/labels/nextcloud.sh"}
            ]'::jsonb)
        )
        OR EXISTS (SELECT 1 FROM jsonb_array_elements(entries) WHERE value->>'uid'<>'0' OR value->>'gid'<>'0'
            OR (value->>'path'='Installomator.sh' AND ((value->>'mode')::int & 64)=0))) THEN
        RAISE EXCEPTION 'invalid reviewed definition source' USING ERRCODE='23514';
    END IF;
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(entries) GROUP BY value->>'path' HAVING count(*)>1) THEN
        RAISE EXCEPTION 'duplicate file path' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
