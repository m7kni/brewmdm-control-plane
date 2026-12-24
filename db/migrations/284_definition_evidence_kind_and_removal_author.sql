-- brewmdm-migration: 284
-- from-digest: f5d62955214fb194438f269adbc78d6c230ee23538f866dfa358efdb68fad0f8
-- to-digest: 8618e7ec0bc9fe41e13db3b9ea6024cd002c01be745887e8eeb6537a30ad413e
-- #4280: a Mac's reading of the reviewed definition files is either measured
-- file metadata (owner, group and mode present) or a digest-and-size reading
-- that carries none of them. Nothing is invented to fit the stricter shape:
-- the kind is stored, and each kind has its own closed entry shape. Rows that
-- carry owner, group and mode take the predecessor's check unchanged, and it
-- stays the default for an insert that names no kind.
ALTER TABLE public.third_party_patcher_file_observations
    ADD COLUMN evidence_kind text NOT NULL DEFAULT 'file-metadata'
        CONSTRAINT patcher_observation_evidence_kind CHECK (evidence_kind IN ('file-metadata','digest-size'));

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
        jsonb_array_length(entries)<>3 OR NOT entries @> '[{"path":"Installomator.sh"},{"path":"fragments/functions.sh"}]'::jsonb
        OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(entries) WHERE value->>'path' ~ '^fragments/labels/[^/]+[.]sh$')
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

-- #4133: a queued removal event may name the group, the assignment and its
-- author. Version 1 keeps its key set, so earlier events stay valid. The
-- author is data: no person acts when the server queues the removal.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_apps_books_removal_queued_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_apps_books_removal_queued_check CHECK (
    event_type <> 'mdm.apps-books.removal-queued' OR (
        actor_user_id IS NULL AND actor_device_id IS NULL
        AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND jsonb_typeof(data->'installId') = 'string'
        AND (data->>'installId') = ((data->>'installId')::uuid)::text
        AND (data->>'installId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data->'commandUuid') = 'string'
        AND (data->>'commandUuid') = ((data->>'commandUuid')::uuid)::text
        AND (data->>'commandUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data->'adamId') = 'string' AND (data->>'adamId') COLLATE "C" ~ '^[1-9][0-9]{0,18}$'
        AND data->>'reason' = 'unassigned'
        AND CASE data->'schemaVersion'
            WHEN '1'::jsonb THEN
                data ?& ARRAY['schemaVersion','installId','commandUuid','adamId','reason']
                AND data - ARRAY['schemaVersion','installId','commandUuid','adamId','reason'] = '{}'::jsonb
            WHEN '2'::jsonb THEN
                data ?& ARRAY['schemaVersion','installId','commandUuid','adamId','reason','groupId','assignmentId','assignedByUserId']
                AND data - ARRAY['schemaVersion','installId','commandUuid','adamId','reason','groupId','assignmentId','assignedByUserId'] = '{}'::jsonb
                AND jsonb_typeof(data->'groupId') = 'string'
                AND (data->>'groupId') = ((data->>'groupId')::uuid)::text
                AND (data->>'groupId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'assignmentId') = 'string'
                AND (data->>'assignmentId') = ((data->>'assignmentId')::uuid)::text
                AND (data->>'assignmentId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'assignedByUserId') = 'string'
                AND (data->>'assignedByUserId') = ((data->>'assignedByUserId')::uuid)::text
                AND (data->>'assignedByUserId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            ELSE false
        END
    ) IS TRUE
) NOT VALID;
