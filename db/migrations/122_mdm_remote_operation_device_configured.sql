-- brewmdm-migration: 122
-- from-digest: 48c96096a120511c1a0ac17f5408c0398170006e36c017b5d6e2a9125e58c59e
-- to-digest: 097be9d99c9650fa1500c77b8475acf2e7ed7171760594882c5d5450c373f2aa

-- The Owner release of an ADE Mac waiting in Setup Assistant (DeviceConfigured,
-- BMC-0133.12) joins the token-free remote-operation audit vocabulary. Every
-- other clause of the remote-operation audit constraint is unchanged.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_remote_operation_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_remote_operation_check CHECK (
    event_type <> 'mdm.remote-operation.requested'
    OR (
        actor_user_id IS NOT NULL AND actor_device_id IS NULL AND subject_id IS NOT NULL
        AND jsonb_typeof(data) = 'object'
        AND data ?& ARRAY['schemaVersion','commandUuid','command']
        AND data - ARRAY['schemaVersion','commandUuid','command'] = '{}'::jsonb
        AND data->'schemaVersion' = '1'::jsonb
        AND jsonb_typeof(data->'commandUuid') = 'string'
        AND ((data->>'commandUuid')::uuid)::text = data->>'commandUuid'
        AND (data->>'commandUuid')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data->'command') = 'string'
        AND data->>'command' IN ('RestartDevice','ShutDownDevice','EnableRemoteDesktop','DisableRemoteDesktop','UnlockUserAccount','DeviceConfigured')
    ) IS TRUE
) NOT VALID;

-- The latest signed Setup Assistant state of an ADE device-channel enrolment:
-- AwaitingConfiguration from its most recent TokenUpdate. It is evidence for
-- the Owner release and the console, never authority by itself; the release
-- re-proves enrolment state under the enrolment row lock.
CREATE TABLE mdm_setup_assistant_states (
    enrolment_id uuid PRIMARY KEY REFERENCES mdm_enrolments(id) ON DELETE CASCADE,
    awaiting_configuration boolean NOT NULL,
    observed_at timestamptz NOT NULL
);
REVOKE ALL ON mdm_setup_assistant_states FROM PUBLIC;
GRANT SELECT, INSERT ON mdm_setup_assistant_states TO brewmdm_app;
GRANT UPDATE (awaiting_configuration, observed_at) ON mdm_setup_assistant_states TO brewmdm_app;
