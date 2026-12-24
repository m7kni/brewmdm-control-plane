-- brewmdm-migration: 067
-- from-digest: f76b56dc272320a8c257324cb8eb0bdcacf6cc3c78e9ed7d1928be8ef4daf4f9
-- to-digest: dccd8fd931825a3c9d305ff870829463d8f4986084427cbcc2126f0e55730d3f
-- mdm.enrolment.rebind-refused names the kind of its subject. subject_id is
-- the held device enrolment's id or, when the channel has no device enrolment
-- yet (before its first TokenUpdate), the name-based device-channel subject.
-- data.subjectKind is 'enrolment' or 'device-channel' accordingly, so a join
-- on mdm_enrolments need not infer which.
--
-- Rows written before this step carry no subjectKind and are backfilled here.
-- The writer used an enrolment subject exactly when it read an mdm_enrolments
-- row, and the application role can neither delete an enrolment nor change
-- its id, so a subject that names an enrolment row is an enrolment and every
-- other subject is a device channel. The backfill only adds the key.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_channel_rebind_check;

UPDATE audit_events SET data = data || jsonb_build_object('subjectKind',
    CASE WHEN EXISTS (SELECT 1 FROM mdm_enrolments enrolment WHERE enrolment.id = audit_events.subject_id)
         THEN 'enrolment' ELSE 'device-channel' END)
WHERE event_type = 'mdm.enrolment.rebind-refused' AND NOT data ? 'subjectKind';

ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_channel_rebind_check CHECK (
    event_type NOT IN ('mdm.enrolment.rebind-refused', 'mdm.enrolment.channel-released') OR (
        actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (
            (
                event_type = 'mdm.enrolment.rebind-refused'
                AND actor_user_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'reason', 'certificateSha256', 'subjectKind']
                AND data - ARRAY['schemaVersion', 'reason', 'certificateSha256', 'subjectKind'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'reason') = 'string'
                AND data ->> 'reason' = 'foreign-lineage-held-channel'
                AND jsonb_typeof(data -> 'certificateSha256') = 'string'
                AND data ->> 'certificateSha256' ~ '^[0-9a-f]{64}$'
                AND jsonb_typeof(data -> 'subjectKind') = 'string'
                AND data ->> 'subjectKind' IN ('enrolment', 'device-channel')
            ) OR (
                event_type = 'mdm.enrolment.channel-released'
                AND actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'targetEnrolmentId', 'enrolmentCount', 'releasedAt']
                AND data - ARRAY['schemaVersion', 'targetEnrolmentId', 'enrolmentCount', 'releasedAt'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'targetEnrolmentId') = 'string'
                AND data ->> 'targetEnrolmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data ->> 'targetEnrolmentId' <> '00000000-0000-0000-0000-000000000000'
                AND jsonb_typeof(data -> 'enrolmentCount') = 'number'
                AND data ->> 'enrolmentCount' ~ '^[1-9][0-9]{0,3}$'
                AND jsonb_typeof(data -> 'releasedAt') = 'string'
                AND data ->> 'releasedAt' ~ 'Z$'
            )
        )
    ) IS TRUE
) NOT VALID;
-- After the backfill every existing row satisfies it, so validate it: the
-- catalog then records that no rebind refusal lacks a subject kind.
ALTER TABLE audit_events VALIDATE CONSTRAINT audit_events_mdm_channel_rebind_check;
