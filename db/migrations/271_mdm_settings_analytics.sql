-- brewmdm-migration: 271
-- from-digest: 12e6a1d8a0b552e315d311ca4cb43207c0a1a85cfd32d794f991ac895ea3b15f
-- to-digest: 641682f0b47fcd15412eb957c047a361b7282ff7b8b9010e1c0e1e1de6eaf4d1
-- Settings receipts and audit record the item name, never its enabled value.
ALTER TABLE mdm_settings_command_receipts DROP CONSTRAINT mdm_settings_command_receipt_check;
ALTER TABLE mdm_settings_command_receipts ADD CONSTRAINT mdm_settings_command_receipt_check CHECK ((
    jsonb_typeof(convert_from(response_json,'UTF8')::jsonb) = 'object'
    AND convert_from(response_json,'UTF8')::jsonb ?& ARRAY['enrolmentId','commandUuid','command','item','state','requestedAt']
    AND convert_from(response_json,'UTF8')::jsonb - ARRAY['enrolmentId','commandUuid','command','item','state','requestedAt'] = '{}'::jsonb
    AND (
        ((convert_from(response_json,'UTF8')::jsonb)->>'command' = 'Settings'
            AND jsonb_typeof((convert_from(response_json,'UTF8')::jsonb)->'item') = 'string'
            AND (convert_from(response_json,'UTF8')::jsonb)->>'item' IN ('DataRoaming','PersonalHotspot','DeviceName','TimeZone','Wallpaper','Bluetooth','SharedDeviceConfiguration','AppAnalytics','DiagnosticSubmission'))
        OR ((convert_from(response_json,'UTF8')::jsonb)->>'command' IN ('RefreshCellularPlans','ClearRestrictionsPassword','LogOutUser','DeleteUser')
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
                AND data->>'item' IN ('DataRoaming','PersonalHotspot','DeviceName','TimeZone','Wallpaper','Bluetooth','SharedDeviceConfiguration','AppAnalytics','DiagnosticSubmission'))
            OR (data->>'command' IN ('RefreshCellularPlans','ClearRestrictionsPassword','LogOutUser','DeleteUser') AND data->'item' = 'null'::jsonb)
        )
    ) IS TRUE
) NOT VALID;
