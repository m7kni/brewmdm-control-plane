-- brewmdm-migration: 137
-- from-digest: 78bac516fb12520854e20bb9214ccd6603283cf15e12b4ba123632862ac5230e
-- to-digest: 49bc5f13e406f070dbfa9987f5df5fa08a6f8ecddeb31e2f9dab19d2e57ff08a

-- BMC-0135.08: the Settings producer also admits DeviceName, TimeZone and
-- Wallpaper items and the RefreshCellularPlans and ClearRestrictionsPassword
-- commands. Receipts and audit stay value-free: a Settings row names its item,
-- any other command carries a JSON null item. Existing rows satisfy both
-- widened checks. The audit check is added NOT VALID, as 000000001027 added
-- the event-type check, so no scan of audit_events holds its lock.
ALTER TABLE mdm_settings_command_receipts DROP CONSTRAINT mdm_settings_command_receipt_check;
ALTER TABLE mdm_settings_command_receipts ADD CONSTRAINT mdm_settings_command_receipt_check CHECK ((
    jsonb_typeof(convert_from(response_json,'UTF8')::jsonb) = 'object'
    AND convert_from(response_json,'UTF8')::jsonb ?& ARRAY['enrolmentId','commandUuid','command','item','state','requestedAt']
    AND convert_from(response_json,'UTF8')::jsonb - ARRAY['enrolmentId','commandUuid','command','item','state','requestedAt'] = '{}'::jsonb
    AND (
        ((convert_from(response_json,'UTF8')::jsonb)->>'command' = 'Settings'
            AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'item') = 'string'
            AND (convert_from(response_json,'UTF8')::jsonb)->>'item' IN ('DataRoaming','PersonalHotspot','DeviceName','TimeZone','Wallpaper'))
        OR ((convert_from(response_json,'UTF8')::jsonb)->>'command' IN ('RefreshCellularPlans','ClearRestrictionsPassword')
            AND (convert_from(response_json,'UTF8')::jsonb)->'item' = 'null'::jsonb)
    )
    AND (convert_from(response_json,'UTF8')::jsonb)->>'state' = 'queued'
    AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'enrolmentId') = 'string'
    AND ((convert_from(response_json,'UTF8')::jsonb)->>'enrolmentId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    AND (convert_from(response_json,'UTF8')::jsonb)->>'enrolmentId' <> '00000000-0000-0000-0000-000000000000'
    AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'commandUuid') = 'string'
    AND ((convert_from(response_json,'UTF8')::jsonb)->>'commandUuid') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    AND (convert_from(response_json,'UTF8')::jsonb)->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
    AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'requestedAt') = 'string'
    AND ((convert_from(response_json,'UTF8')::jsonb)->>'requestedAt')::timestamptz = created_at
) IS TRUE);

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_settings_command_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_settings_command_check CHECK (
    event_type <> 'mdm.settings-command.requested' OR (
        actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'
        AND actor_device_id IS NULL AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion','commandUuid','command','item']
        AND data - ARRAY['schemaVersion','commandUuid','command','item'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data->'commandUuid') = 'string'
        AND data->>'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data->>'commandUuid' <> '00000000-0000-0000-0000-000000000000'
        AND (
            (data->>'command' = 'Settings' AND jsonb_typeof(data->'item') = 'string'
                AND data->>'item' IN ('DataRoaming','PersonalHotspot','DeviceName','TimeZone','Wallpaper'))
            OR (data->>'command' IN ('RefreshCellularPlans','ClearRestrictionsPassword') AND data->'item' = 'null'::jsonb)
        )
    ) IS TRUE
) NOT VALID;
