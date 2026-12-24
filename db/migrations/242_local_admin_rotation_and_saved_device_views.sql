-- brewmdm-migration: 242
-- from-digest: 42e4f5864b288c875d90f2b5cb7d51fdaec44a90a322db0d60a4692e25f9b160
-- to-digest: e7e6dd0f8109dbf8782846f6d4f5309b8ba5d74fb69572a80d6e16f7defc9767
-- Persist only a disclosure timestamp and the closed reason for a server request.
ALTER TABLE mdm_ade_local_admin_custody
    ADD COLUMN first_revealed_at timestamptz CHECK (first_revealed_at IS NULL OR isfinite(first_revealed_at)),
    ADD COLUMN automatic_rotation_reason text,
    DROP CONSTRAINT mdm_ade_local_admin_custody_check;
ALTER TABLE mdm_ade_local_admin_custody
    ADD CONSTRAINT mdm_ade_local_admin_custody_requester_check CHECK ((
        (operation = 'create' AND requested_by IS NULL AND automatic_rotation_reason IS NULL)
        OR (operation = 'rotate' AND requested_by IS NOT NULL AND automatic_rotation_reason IS NULL)
        OR (operation = 'rotate' AND requested_by IS NULL AND automatic_rotation_reason IN ('after-reveal', 'maximum-age'))
    ) IS TRUE);
GRANT UPDATE (first_revealed_at) ON mdm_ade_local_admin_custody TO brewmdm_app;

-- Keep the existing event name and policy, reveal and resolution shapes.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_local_admin_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_local_admin_check CHECK (
    event_type NOT IN ('mdm.local-admin.policy-saved', 'mdm.local-admin.credential-requested', 'mdm.local-admin.credential-resolved', 'mdm.local-admin.password-revealed') OR (
        actor_device_id IS NULL
        AND (actor_user_id IS NULL OR actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid)
        AND jsonb_typeof(data) = 'object'
        AND (data -> 'schemaVersion') = '1'::jsonb
        AND CASE event_type
            WHEN 'mdm.local-admin.policy-saved' THEN
                actor_user_id IS NOT NULL AND subject_id IS NULL
                AND (data ?& ARRAY['schemaVersion', 'serverId', 'profileUuid', 'primaryAccount', 'adminHidden', 'rotationIntervalDays'])
                AND ((data - ARRAY['schemaVersion', 'serverId', 'profileUuid', 'primaryAccount', 'adminHidden', 'rotationIntervalDays']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'serverId') = 'string' AND (data ->> 'serverId') ~ '^[!-~]{1,255}$'
                AND jsonb_typeof(data -> 'profileUuid') = 'string' AND (data ->> 'profileUuid') ~ '^[!-~]{1,255}$'
                AND jsonb_typeof(data -> 'primaryAccount') = 'string' AND (data ->> 'primaryAccount') IN ('standard', 'administrator')
                AND jsonb_typeof(data -> 'adminHidden') = 'boolean'
                AND jsonb_typeof(data -> 'rotationIntervalDays') = 'number' AND (data ->> 'rotationIntervalDays') ~ '^[0-9]{1,3}$'
                AND (data ->> 'rotationIntervalDays')::integer BETWEEN 1 AND 365
            WHEN 'mdm.local-admin.credential-requested' THEN
                subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (data ?& ARRAY['schemaVersion', 'credentialId', 'operation', 'commandUuid'])
                AND ((data - ARRAY['schemaVersion', 'credentialId', 'operation', 'commandUuid', 'automaticReason']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'credentialId') = 'string'
                AND (data ->> 'credentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'operation') = 'string'
                AND (
                    ((data ->> 'operation') = 'create' AND actor_user_id IS NULL AND NOT (data ? 'automaticReason'))
                    OR ((data ->> 'operation') = 'rotate' AND actor_user_id IS NOT NULL AND NOT (data ? 'automaticReason'))
                    OR ((data ->> 'operation') = 'rotate' AND actor_user_id IS NULL
                        AND jsonb_typeof(data -> 'automaticReason') = 'string'
                        AND (data ->> 'automaticReason') IN ('after-reveal', 'maximum-age'))
                )
                AND jsonb_typeof(data -> 'commandUuid') = 'string'
                AND (data ->> 'commandUuid') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            WHEN 'mdm.local-admin.credential-resolved' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (data ?& ARRAY['schemaVersion', 'credentialId', 'operation', 'outcome'])
                AND ((data - ARRAY['schemaVersion', 'credentialId', 'operation', 'outcome']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'credentialId') = 'string'
                AND (data ->> 'credentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'operation') = 'string' AND (data ->> 'operation') IN ('create', 'rotate')
                AND jsonb_typeof(data -> 'outcome') = 'string' AND (data ->> 'outcome') IN ('current', 'failed', 'uncertain')
            WHEN 'mdm.local-admin.password-revealed' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND (data ?& ARRAY['schemaVersion', 'credentialId', 'credentialState', 'generationCurrent', 'reasonCode', 'stepUp'])
                AND ((data - ARRAY['schemaVersion', 'credentialId', 'credentialState', 'generationCurrent', 'reasonCode', 'stepUp']) = '{}'::jsonb)
                AND jsonb_typeof(data -> 'credentialId') = 'string'
                AND (data ->> 'credentialId') ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'credentialState') = 'string' AND (data ->> 'credentialState') IN ('pending', 'current', 'uncertain', 'superseded')
                AND jsonb_typeof(data -> 'generationCurrent') = 'boolean'
                AND jsonb_typeof(data -> 'reasonCode') = 'string' AND (data ->> 'reasonCode') IN ('user_locked_out', 'device_recovery', 'security_investigation', 'other')
                AND jsonb_typeof(data -> 'stepUp') = 'string' AND (data ->> 'stepUp') = 'fresh-native-owner'
            ELSE false
        END
    ) IS TRUE
) NOT VALID;

-- Carry forward only retained, authorised reveals of the same enrolment and
-- current generation. Keep the timestamp on the version that was disclosed.
-- The scheduler considers uncertain login passwords alongside the current one;
-- no custody transition or rewrite of the audit history is needed.
WITH first_disclosure AS (
    SELECT c.id, min(a.occurred_at) AS revealed_at
    FROM mdm_ade_local_admin_custody c
    JOIN mdm_enrolments e ON e.id = c.enrolment_id AND e.device_channel_id = c.device_channel_id
    JOIN mdm_devices d ON d.device_channel_id = c.device_channel_id AND d.authentication_generation = c.authentication_generation
    JOIN audit_events a ON a.subject_id = c.enrolment_id AND a.data ->> 'credentialId' = c.id::text
    WHERE c.state IN ('pending', 'current', 'uncertain')
      AND e.user_channel_id IS NULL AND e.enabled AND NOT e.checked_out AND d.platform = 'macos'
      AND a.event_type = 'mdm.local-admin.password-revealed' AND a.actor_user_id IS NOT NULL
      AND a.data -> 'generationCurrent' = 'true'::jsonb
      AND a.data ->> 'credentialState' IN ('pending', 'current', 'uncertain')
      AND isfinite(a.occurred_at) AND a.occurred_at >= c.requested_at
    GROUP BY c.id
)
UPDATE mdm_ade_local_admin_custody c SET first_revealed_at = first_disclosure.revealed_at
FROM first_disclosure WHERE c.id = first_disclosure.id;

-- Personal display preferences, not device assignments or visibility rules.
CREATE TABLE device_view_preferences (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    revision bigint NOT NULL CHECK (revision > 0),
    columns text,
    views jsonb NOT NULL CHECK (jsonb_typeof(views) = 'array')
);

REVOKE ALL ON device_view_preferences FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON device_view_preferences TO brewmdm_app;
