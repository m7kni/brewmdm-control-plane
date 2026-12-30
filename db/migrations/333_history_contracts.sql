-- brewmdm-migration: 333
-- from-digest: 92ff4b1b77c8c55527de9c2fbb9edcdd5d5b1552480f957a38ad8d7a0a2e785b
-- to-digest: caea57074184033df33849b90239db1f210dfe08b2b7d8458d8b4d116e810813
-- Rows are retained by the release ledger, the parent export job, or the
-- delivered-event maintenance function. Command and SBOM retention stay direct.
REVOKE DELETE ON public.endpoint_update_releases, public.endpoint_update_release_manifests,
    public.endpoint_update_rollback_directives, public.endpoint_update_rollout_rings,
    public.endpoint_update_promotion_history, public.endpoint_update_assignments,
    public.materialized_export_audit_events, public.upgrade_safety_deferrals,
    public.audit_events FROM brewmdm_app;
REVOKE UPDATE ON public.endpoint_update_release_manifests, public.endpoint_update_rollback_directives,
    public.endpoint_update_promotion_history, public.api_token_scopes, public.command_results,
    public.command_failure_receipts, public.command_output_chunks, public.upgrade_safety_deferral_events
    FROM brewmdm_app;

-- Row locks for package verification, assignment resolution and scope checks
-- need UPDATE on one column. Use the constant marker from publication choices.
ALTER TABLE public.endpoint_update_release_manifests ADD COLUMN lock_marker boolean NOT NULL DEFAULT true CHECK (lock_marker);
ALTER TABLE public.endpoint_update_rollback_directives ADD COLUMN lock_marker boolean NOT NULL DEFAULT true CHECK (lock_marker);
ALTER TABLE public.api_token_scopes ADD COLUMN lock_marker boolean NOT NULL DEFAULT true CHECK (lock_marker);
GRANT UPDATE (lock_marker) ON public.endpoint_update_release_manifests,
    public.endpoint_update_rollback_directives, public.api_token_scopes TO brewmdm_app;

-- Keep four SQL row sources eligible for planner inlining: assignment and
-- patch filters must reach the underlying joins, and both retention callers
-- apply an outer page limit. Their table references are schema-qualified.
DO $$
DECLARE
    routine regprocedure;
BEGIN
    FOR routine IN
        SELECT p.oid::regprocedure FROM pg_proc p
        WHERE p.pronamespace = 'public'::regnamespace AND p.prokind = 'f'
          AND p.proowner = current_user::regrole AND NOT p.prosecdef
          AND NOT EXISTS (SELECT FROM unnest(p.proconfig) setting WHERE setting LIKE 'search_path=%')
          AND NOT EXISTS (SELECT FROM pg_depend d WHERE d.classid = 'pg_proc'::regclass
                          AND d.objid = p.oid AND d.deptype = 'e')
          AND p.oid NOT IN ('public.access_rows(uuid,uuid[],boolean,uuid[])'::regprocedure,
              'public.patch_device_evidence(uuid[])'::regprocedure,
              'public.expired_availability_baselines(timestamptz)'::regprocedure,
              'public.expired_mdm_declaration_status_reports(timestamptz)'::regprocedure)
    LOOP
        EXECUTE format('ALTER FUNCTION %s SET search_path = pg_catalog, public, pg_temp', routine);
    END LOOP;
END
$$;

-- Treat pre-XML commands and unreadable documents as incomplete. This helper
-- is used only while bringing historical rows under the current checks.
CREATE FUNCTION public.command_history_xml_valid(payload bytea) RETURNS boolean
LANGUAGE plpgsql STRICT SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF substring(payload FROM 1 FOR 5) <> convert_to('<?xml', 'UTF8') THEN
        RETURN false;
    END IF;
    RETURN NOT xpath_exists(
        '//*[local-name()="key"][normalize-space(.)="PIN" or normalize-space(.)="UnlockToken" or normalize-space(.)="ReturnToService" or normalize-space(.)="WiFiProfileData" or normalize-space(.)="MDMProfileData" or normalize-space(.)="BootstrapToken"]',
        XMLPARSE(DOCUMENT convert_from(payload, 'UTF8'))
    );
EXCEPTION WHEN invalid_xml_document OR character_not_in_repertoire OR untranslatable_character THEN
    RETURN false;
END
$$;

-- Only replace nonconforming payloads. Keep command identity and all queue,
-- result and history links. Never reconstruct an executable command.
UPDATE public.mdm_commands SET raw_payload = convert_to(CASE request_type
    WHEN 'RotateFileVaultKey' THEN 'BREWMDM-SEALED:RotateFileVaultKey'
    ELSE '<?xml version="1.0"?><plist version="1.0"><dict/></plist>' END, 'UTF8')
WHERE CASE WHEN request_type IN ('DeviceLock', 'EraseDevice', 'ClearPasscode')
           THEN NOT public.command_history_xml_valid(raw_payload) ELSE false END
    OR NOT (
        (request_type = 'RotateFileVaultKey' AND raw_payload = convert_to('BREWMDM-SEALED:RotateFileVaultKey', 'UTF8'))
        OR (request_type <> 'RotateFileVaultKey' AND position(convert_to('<key>FileVaultUnlock</key>', 'UTF8') IN raw_payload) = 0)
        OR (
            public.brewmdm_bytea_occurrences(raw_payload, convert_to('<key>FileVaultUnlock</key>', 'UTF8')) = 1
            AND public.brewmdm_bytea_occurrences(raw_payload, convert_to('<key>FileVaultUnlock</key><dict><key>Password</key><string>BREWMDM-SEALED</string></dict>', 'UTF8')) = 1
            AND public.brewmdm_bytea_occurrences(raw_payload, convert_to('<dict><key>Password</key><string>BREWMDM-SEALED</string></dict>', 'UTF8')) = 1
            AND public.brewmdm_bytea_occurrences(raw_payload, convert_to('<key>Password</key>', 'UTF8')) = 1
            AND position(convert_to('PrivateKeyExport', 'UTF8') IN raw_payload) = 0
            AND (request_type <> 'RotateFileVaultKey' OR substring(raw_payload FROM 1 FOR 5) = convert_to('<?xml', 'UTF8'))
        )
    );
DROP FUNCTION public.command_history_xml_valid(bytea);
ALTER TABLE public.mdm_commands
    VALIDATE CONSTRAINT mdm_commands_destructive_secret_free_check,
    VALIDATE CONSTRAINT mdm_commands_filevault_sealed_body_check;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_user_preassigned_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_user_preassigned_check CHECK (
    CASE
        WHEN event_type <> 'user.preassigned' THEN true
        ELSE actor_user_id IS NOT NULL AND subject_id IS NOT NULL AND actor_device_id IS NULL
            AND jsonb_typeof(data) = 'object'
            AND (data ? 'role') <> (data ? 'customRoleId')
            AND data - ARRAY['role', 'customRoleId'] = '{}'::jsonb
            AND (NOT (data ? 'role') OR (data ->> 'role') IN ('admin', 'operator', 'auditor'))
            AND (NOT (data ? 'customRoleId') OR (jsonb_typeof(data -> 'customRoleId') = 'string'
                AND (data ->> 'customRoleId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
    END IS TRUE
) NOT VALID;

ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_runtime_setting_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_runtime_setting_check CHECK (
    CASE
        WHEN event_type <> 'settings.runtime.changed' THEN true
        WHEN NOT (data ? 'sessionId') THEN (
            actor_user_id IS NOT NULL
            AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id IS NULL
            AND jsonb_typeof(data) = 'object'
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'key') = 'string'
            AND length(data->>'key') <= 96
            AND (data->>'key') COLLATE "C" ~ '^[a-z][a-zA-Z0-9]*(\.[a-z][a-zA-Z0-9]*){1,4}$'
            AND jsonb_typeof(data->'revision') = 'number'
            AND (data->>'revision') ~ '^[1-9][0-9]{0,17}$'
            AND CASE WHEN data->>'key' = 'mail.connection' THEN
                data - ARRAY['schemaVersion','key','revision','before','after'] = '{}'::jsonb
                AND data->'before' IN ('"configured"'::jsonb, '"unconfigured"'::jsonb)
                AND data->'after' IN ('"configured"'::jsonb, '"unconfigured"'::jsonb)
            ELSE data - ARRAY['schemaVersion','key','revision'] = '{}'::jsonb END
        ) IS TRUE
        WHEN jsonb_typeof(data) = 'object' THEN (
            actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id IS NULL
            AND data ?& ARRAY['schemaVersion','sessionId','key','before','after','revision']
            AND data - ARRAY['schemaVersion','sessionId','key','before','after','revision'] = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'sessionId') = 'string'
                AND (data->>'sessionId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'sessionId' <> '00000000-0000-0000-0000-000000000000'
            AND jsonb_typeof(data->'key') = 'string'
                AND length(data->>'key') <= 96
                AND (data->>'key') COLLATE "C" ~ '^[a-z][a-zA-Z0-9]*(\.[a-z][a-zA-Z0-9]*){1,4}$'
            AND jsonb_typeof(data->'before') IN ('boolean', 'number', 'string', 'array')
            AND jsonb_typeof(data->'after') IN ('boolean', 'number', 'string', 'array')
            AND (data->>'key' <> 'mail.connection' OR (
                data->'before' IN ('"configured"'::jsonb, '"unconfigured"'::jsonb)
                AND data->'after' IN ('"configured"'::jsonb, '"unconfigured"'::jsonb)))
            AND jsonb_typeof(data->'revision') = 'number'
                AND (data->>'revision') ~ '^[1-9][0-9]{0,17}$'
        ) IS TRUE
        ELSE false
    END
) NOT VALID;
