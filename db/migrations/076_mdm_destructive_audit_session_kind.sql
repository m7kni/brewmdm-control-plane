-- brewmdm-migration: 076
-- from-digest: f094060622503144eb4c3b6e7f32f5d7586285a733ab744c8cfbc41453c38802
-- to-digest: 6f61ca54d71b351a7772dee857fe548cc40f36f9be7d85bdc6810ec0daa5a97f
-- New destructive-command events identify the persisted session authority.
-- Historical v1 events remain untouched: NOT VALID enforces v2 only on new
-- writes, without fabricating session provenance for the immutable ledger.
ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_destructive_command_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_destructive_command_check CHECK (
    event_type <> 'mdm.destructive-command.requested' OR (
        actor_user_id IS NOT NULL
        AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND actor_device_id IS NULL
        AND subject_id IS NOT NULL
        AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '2'::jsonb
        AND data ?& ARRAY['schemaVersion', 'sessionKind', 'commandUuid', 'command', 'platform', 'messageIncluded', 'phoneNumberIncluded', 'pinIncluded', 'preserveDataPlan', 'disallowProximitySetup', 'obliterationBehavior', 'returnToService', 'unlockTokenSource']
        AND data - ARRAY['schemaVersion', 'sessionKind', 'commandUuid', 'command', 'platform', 'messageIncluded', 'phoneNumberIncluded', 'pinIncluded', 'preserveDataPlan', 'disallowProximitySetup', 'obliterationBehavior', 'returnToService', 'unlockTokenSource'] = '{}'::jsonb
        AND jsonb_typeof(data -> 'sessionKind') = 'string'
        AND data ->> 'sessionKind' IN ('credential', 'oidc')
        AND jsonb_typeof(data -> 'commandUuid') = 'string'
        AND data ->> 'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
        AND data ->> 'commandUuid' <> '00000000-0000-0000-0000-000000000000'
        AND jsonb_typeof(data -> 'command') = 'string'
        AND data ->> 'command' IN ('DeviceLock', 'EraseDevice', 'ClearPasscode')
        AND jsonb_typeof(data -> 'platform') = 'string'
        AND data ->> 'platform' IN ('macOS', 'iOS')
        AND jsonb_typeof(data -> 'messageIncluded') = 'boolean'
        AND jsonb_typeof(data -> 'phoneNumberIncluded') = 'boolean'
        AND jsonb_typeof(data -> 'pinIncluded') = 'boolean'
        AND jsonb_typeof(data -> 'preserveDataPlan') = 'boolean'
        AND jsonb_typeof(data -> 'disallowProximitySetup') = 'boolean'
        AND jsonb_typeof(data -> 'obliterationBehavior') = 'string'
        AND data ->> 'obliterationBehavior' IN ('DoNotObliterate', 'not-applicable')
        AND jsonb_typeof(data -> 'returnToService') = 'string'
        AND data ->> 'returnToService' IN ('not-requested', 'not-applicable')
        AND jsonb_typeof(data -> 'unlockTokenSource') = 'string'
        AND data ->> 'unlockTokenSource' IN ('escrow', 'not-applicable')
        AND (data ->> 'platform' = 'iOS' OR (data ->> 'command' <> 'ClearPasscode' AND data ->> 'returnToService' = 'not-applicable' AND data ->> 'unlockTokenSource' = 'not-applicable'))
        AND (data ->> 'platform' = 'macOS' OR (data -> 'pinIncluded' = 'false'::jsonb AND data ->> 'obliterationBehavior' = 'not-applicable'))
    ) IS TRUE
) NOT VALID;
