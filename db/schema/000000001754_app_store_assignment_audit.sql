-- Audit events for assigning an App Store app to a device group, or changing or
-- withdrawing that assignment. The unit that holds the licences is the subject.
-- before and after are the assignment's options. No event uses these names yet.
INSERT INTO public.audit_event_types (event_type) VALUES
    ('mdm.apps-books.assignment-set'),
    ('mdm.apps-books.assignment-withdrawn');

ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_apps_books_assignment_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.apps-books.assignment-set', 'mdm.apps-books.assignment-withdrawn') THEN true
        ELSE (
            actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion','unitId','adamId','pricingParam','groupId','assignmentId']
            AND data - ARRAY['schemaVersion','unitId','adamId','pricingParam','groupId','assignmentId',
                'sessionId','agentCredentialId','agentUseId','before','after'] = '{}'::jsonb
            AND data->>'unitId' = subject_id::text
            AND (data ? 'sessionId') <> (data ? 'agentCredentialId')
            AND COALESCE(data->>'sessionId', data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND (NOT data ? 'agentUseId' OR (data ? 'agentCredentialId'
                AND (data->>'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'))
            AND (data->>'groupId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND (data->>'assignmentId') COLLATE "C" ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
            AND jsonb_typeof(data->'adamId') = 'string' AND jsonb_typeof(data->'pricingParam') = 'string'
            AND CASE event_type
                WHEN 'mdm.apps-books.assignment-set' THEN
                    jsonb_typeof(data->'after') = 'object'
                    AND (NOT data ? 'before' OR jsonb_typeof(data->'before') = 'object')
                ELSE jsonb_typeof(data->'before') = 'object' AND NOT data ? 'after'
            END
        ) IS TRUE
    END
) NOT VALID;
