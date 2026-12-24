-- brewmdm-migration: 216
-- from-digest: 2e0b5639dc17596a59e9c9908c9532301772d8161470402813888c97fc5aeb19
-- to-digest: d389d0e00941e7fbc4cc36ea941ce2277767c74585d22538ecf3ff798ee57950

-- Device secrets is a separate permission on an explicitly issued Owner grant.
ALTER TABLE api_token_scopes DROP CONSTRAINT api_token_scopes_scope_check;
ALTER TABLE api_token_scopes ADD CONSTRAINT api_token_scopes_scope_check
    CHECK (scope IN ('fleet-config:export','fleet-config:plan','fleet-config:apply','agent:operations','agent:enrolment-profiles','agent:device-secrets','fleet:read','vulnerabilities:read','policy:read'));

-- A suspension has one actor kind, even after a browser session is pruned.
ALTER TABLE fleet_config_ownership_suspensions ALTER COLUMN session_id DROP NOT NULL;
ALTER TABLE fleet_config_ownership_suspensions ADD COLUMN agent_use_id uuid REFERENCES api_token_audit_events(id);
ALTER TABLE fleet_config_ownership_suspensions ADD CONSTRAINT fleet_config_ownership_suspensions_actor_check
    CHECK (num_nonnulls(session_id, agent_use_id) = 1);

-- Keep browser and credential provenance distinct on the existing audit facts.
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
        AND data ->> 'sessionKind' IN ('credential', 'oidc', 'agent-credential')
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

ALTER TABLE audit_events DROP CONSTRAINT audit_events_mdm_activation_lock_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_mdm_activation_lock_check CHECK (
    event_type NOT IN ('mdm.activation-lock.bypass-code-escrowed', 'mdm.activation-lock.bypass-code-missed', 'mdm.activation-lock.bypass-code-revealed', 'mdm.activation-lock.policy-requested', 'mdm.activation-lock.bypass-code-baseline') OR (
        actor_device_id IS NULL
        AND jsonb_typeof(data) = 'object'
        AND data -> 'schemaVersion' = '1'::jsonb
        AND (event_type = 'mdm.activation-lock.bypass-code-baseline'
            OR (subject_id IS NOT NULL AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid))
        AND (
            (
                event_type = 'mdm.activation-lock.bypass-code-baseline'
                AND actor_user_id IS NULL
                AND subject_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'count']
                AND data - ARRAY['schemaVersion', 'count'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'count') = 'number'
                AND data ->> 'count' ~ '^[1-9][0-9]{0,8}$'
            ) OR (
                event_type = 'mdm.activation-lock.bypass-code-escrowed'
                AND actor_user_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'commandUuid']
                AND data - ARRAY['schemaVersion', 'commandUuid'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'commandUuid') = 'string'
                AND data ->> 'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            ) OR (
                event_type = 'mdm.activation-lock.bypass-code-missed'
                AND actor_user_id IS NULL
                AND data ?& ARRAY['schemaVersion', 'platform', 'windowEndsAt']
                AND data - ARRAY['schemaVersion', 'platform', 'windowEndsAt'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'platform') = 'string'
                AND data ->> 'platform' IN ('ios', 'macos')
                AND jsonb_typeof(data -> 'windowEndsAt') = 'string'
                AND data ->> 'windowEndsAt' ~ 'Z$'
            ) OR (
                event_type = 'mdm.activation-lock.bypass-code-revealed'
                AND actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'escrowId', 'reasonCode', 'stepUp', 'escrowGeneration', 'escrowCurrent']
                AND data - ARRAY['schemaVersion', 'escrowId', 'reasonCode', 'stepUp', 'escrowGeneration', 'escrowCurrent'] = '{}'::jsonb
                AND (jsonb_typeof(data -> 'escrowGeneration') = 'null'
                    OR (jsonb_typeof(data -> 'escrowGeneration') = 'string' AND data ->> 'escrowGeneration' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'))
                AND jsonb_typeof(data -> 'escrowCurrent') = 'boolean'
                AND jsonb_typeof(data -> 'escrowId') = 'string'
                AND data ->> 'escrowId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'reasonCode') = 'string'
                AND data ->> 'reasonCode' IN ('user_locked_out', 'device_recovery', 'security_investigation', 'other')
                AND jsonb_typeof(data -> 'stepUp') = 'string'
                AND data ->> 'stepUp' IN ('per-reveal-assertion', 'step-up-window', 'agent-credential')
            ) OR (
                event_type = 'mdm.activation-lock.policy-requested'
                AND actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND data ?& ARRAY['schemaVersion', 'commandUuid', 'allowedWhileSupervised']
                AND data - ARRAY['schemaVersion', 'commandUuid', 'allowedWhileSupervised'] = '{}'::jsonb
                AND jsonb_typeof(data -> 'commandUuid') = 'string'
                AND data ->> 'commandUuid' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND jsonb_typeof(data -> 'allowedWhileSupervised') = 'boolean'
            )
        )
    ) IS TRUE
) NOT VALID;
