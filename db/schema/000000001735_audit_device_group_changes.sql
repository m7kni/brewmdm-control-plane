-- Audit events for creating a device group and for changing its name,
-- description, members or priority. Deleting a group and changing its rule have
-- their own events.
INSERT INTO public.audit_event_types (event_type) VALUES
    ('device-group.created'),
    ('device-group.updated');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_group_change_check CHECK (
    CASE
        WHEN event_type NOT IN ('device-group.created', 'device-group.updated') THEN true
        ELSE (
            actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND data->'schemaVersion' = '1'::jsonb
            AND data - 'schemaVersion' - 'changes' - 'agentCredentialId' = '{}'::jsonb
            AND (NOT data ? 'agentCredentialId' OR (
                jsonb_typeof(data->'agentCredentialId') = 'string'
                AND data->>'agentCredentialId' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'))
            AND CASE
                WHEN event_type = 'device-group.created' THEN NOT data ? 'changes'
                WHEN jsonb_typeof(data->'changes') = 'array' THEN
                    jsonb_array_length(data->'changes') BETWEEN 1 AND 4
                    AND data->'changes' <@ '["name", "description", "members", "priority"]'::jsonb
                ELSE false
            END
        ) IS TRUE
    END
) NOT VALID;
