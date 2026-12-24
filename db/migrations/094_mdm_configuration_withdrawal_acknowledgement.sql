-- brewmdm-migration: 094
-- from-digest: 962739f6e098141e53fd7ccc557e6bca22905761e6e7e02262e63e2902b0bce1
-- to-digest: 364110f09038d7bd94f3a5c10a31bc124de4c1b3e28338c9665380eb80dcf03d

-- A withdraw-from-all-targets operation may carry update-deadline
-- acknowledgements. The audit event gains two optional, value-free keys: how many
-- extensions were approved and the fingerprint of the mutation they were bound to.
-- The reasons stay in mdm_update_deadline_acknowledgements. Only the event's own
-- data constraint changes; the wrapped audit_events constraints already admit the
-- event and are not touched.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_configuration_withdrawn_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_configuration_withdrawn_check CHECK (
    event_type <> 'mdm.configuration.withdrawn' OR ((
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion','configurationKind','configuration','previewId','devices','directTargets','layerTargets','cohortTargets','publicationId']
        AND data - ARRAY['schemaVersion','configurationKind','configuration','previewId','devices','directTargets','layerTargets','cohortTargets','publicationId','deadlineAcknowledgements','deadlineMutationFingerprint'] = '{}'::jsonb
        AND data -> 'schemaVersion' = '1'::jsonb
        AND data ->> 'configurationKind' IN ('declaration','profile')
        AND jsonb_typeof(data -> 'configuration') = 'string'
        AND length(data ->> 'configuration') BETWEEN 1 AND 1024
        AND jsonb_typeof(data -> 'previewId') = 'string'
        AND data ->> 'previewId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND jsonb_typeof(data -> 'devices') = 'number'
        AND jsonb_typeof(data -> 'directTargets') = 'number'
        AND jsonb_typeof(data -> 'layerTargets') = 'number'
        AND jsonb_typeof(data -> 'cohortTargets') = 'number'
        AND (data ->> 'devices') ~ '^[0-9]{1,9}$'
        AND (data ->> 'directTargets') ~ '^[0-9]{1,9}$'
        AND (data ->> 'layerTargets') ~ '^[0-9]{1,9}$'
        AND (data ->> 'cohortTargets') ~ '^[0-9]{1,9}$'
        AND jsonb_typeof(data -> 'publicationId') IN ('string','null')
        AND ((data -> 'publicationId') = 'null'::jsonb) = ((data ->> 'cohortTargets') = '0')
        -- Both acknowledgement keys, or neither.
        AND (data ? 'deadlineAcknowledgements') = (data ? 'deadlineMutationFingerprint')
        AND (NOT (data ? 'deadlineAcknowledgements') OR (
            jsonb_typeof(data -> 'deadlineAcknowledgements') = 'number'
            AND (data ->> 'deadlineAcknowledgements') ~ '^[1-9][0-9]{0,8}$'
            AND jsonb_typeof(data -> 'deadlineMutationFingerprint') = 'string'
            AND (data ->> 'deadlineMutationFingerprint') ~ '^[0-9a-f]{64}$'
        ))
    ) IS TRUE)
) NOT VALID;
