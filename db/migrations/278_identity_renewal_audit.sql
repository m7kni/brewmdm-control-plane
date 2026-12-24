-- brewmdm-migration: 278
-- from-digest: e8b16de1dc4f48db3e4fe5a4c7f4b111a9e2256cfc3e25bcedba4df3f3433f7d
-- to-digest: 818be4b3924096984002cdde0063856c917fe1aedbfaa6f3c51cca0b566dc1b4
-- Attribute replacement requests to a browser session or a recorded agent use.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_mdm_enrolment_acme_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_enrolment_acme_check CHECK (
    CASE event_type
        WHEN 'mdm.enrolment.acme-identity-issued' THEN (
            actor_user_id IS NULL AND actor_device_id IS NULL
            AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion','orderId','certificateSha256','attestationFormat','mode']
            AND data - ARRAY['schemaVersion','orderId','certificateSha256','attestationFormat','mode'] = '{}'::jsonb
            AND data->>'orderId' = subject_id::text
            AND jsonb_typeof(data->'certificateSha256') = 'string'
            AND (data->>'certificateSha256') COLLATE "C" ~ '^[0-9a-f]{64}$'
            AND data->>'attestationFormat' = 'apple'
            AND data->>'mode' IN ('initial', 'ade', 'replacement')
        ) IS TRUE
        WHEN 'mdm.enrolment.identity-replacement-requested' THEN (
            actor_user_id IS NOT NULL AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
            AND jsonb_typeof(data) = 'object' AND data->'schemaVersion' = '1'::jsonb
            AND data ?& ARRAY['schemaVersion','enrolmentId','commandId','targetProtocol','reason']
            AND data - ARRAY['schemaVersion','enrolmentId','commandId','targetProtocol','reason','sessionId','agentCredentialId','agentUseId'] = '{}'::jsonb
            AND data->>'enrolmentId' = subject_id::text
            AND jsonb_typeof(data->'commandId') = 'string'
            AND (data->>'commandId') = ((data->>'commandId')::uuid)::text
            AND (data->>'commandId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            AND data->>'targetProtocol' IN ('scep', 'acme')
            AND data->>'reason' IN ('expiry', 'protocol-migration')
            AND CASE WHEN data ? 'sessionId' THEN
                NOT (data ?| ARRAY['agentCredentialId','agentUseId'])
                AND jsonb_typeof(data->'sessionId') = 'string'
                AND (data->>'sessionId') = ((data->>'sessionId')::uuid)::text
                AND (data->>'sessionId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            ELSE
                jsonb_typeof(data->'agentCredentialId') = 'string'
                AND (data->>'agentCredentialId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'agentCredentialId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data->'agentUseId') = 'string'
                AND (data->>'agentUseId') COLLATE "C" ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'agentUseId' <> '00000000-0000-0000-0000-000000000000'
            END
        ) IS TRUE
        ELSE true
    END
) NOT VALID;
