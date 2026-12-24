-- A scheduled evaluation of a group's rule can move members, and nobody asked for
-- it. That event names no person: it says that the schedule caused it, and it can
-- change nothing but members. Every other change still names the person who made it.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_device_group_change_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_group_change_check CHECK (
    CASE
        WHEN event_type NOT IN ('device-group.created', 'device-group.updated') THEN true
        WHEN event_type = 'device-group.updated' AND data ? 'trigger' THEN (
            actor_user_id IS NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND data = '{"schemaVersion": 1, "trigger": "schedule", "changes": ["members"]}'::jsonb
        ) IS TRUE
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
