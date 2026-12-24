-- brewmdm-migration: 299
-- from-digest: 24e39611e346fa1dea16688cca7ea13e845ce34b1f6a3321329ecc0c5e4cb61c
-- to-digest: dfa59d107208271a03b7b6081e5c2386b53e794e995085f837e37f83223e2ce4
-- #4552: the actor, subject and data rules that audit_events_check,
-- audit_events_actor_subject_check, audit_events_event_type_check and
-- audit_events_check2 held for every event move to a check for each family. Each
-- check returns true for a name it does not own. The four shared checks still
-- apply until the next step drops them. NOT VALID, as the shared checks are: an
-- older row was correct when it was written.
--
-- IS TRUE makes a rule that evaluates to NULL refuse the row. The shared checks
-- accepted one, such as a device.authentication.anomaly whose class is null.

-- Sign-in, users, recovery and invitations.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_identity_check CHECK (
    CASE
        WHEN event_type NOT IN ('credential.disabled', 'development.authentication.used', 'invitation.accepted', 'invitation.created',
                'recovery.address.changed', 'recovery.address.registered', 'recovery.request.unknown',
                'recovery.session.created', 'recovery.token.consumed', 'recovery.token.failed',
                'recovery.token.issued', 'user.authenticated', 'user.bootstrapped', 'user.disabled',
                'user.display-name.changed', 'user.reinstated', 'user.removed', 'user.role.changed') THEN true
        ELSE (CASE
            WHEN event_type IN ('credential.disabled', 'recovery.session.created', 'user.disabled', 'user.reinstated',
                    'user.removed', 'user.role.changed') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'development.authentication.used' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'outcome'
                AND (data - 'outcome') = '{}'::jsonb
                AND jsonb_typeof(data->'outcome') = 'string'
                AND data->>'outcome' IN ('accepted', 'refused')
            WHEN event_type = 'invitation.accepted' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['invitationId', 'role']
                AND (data - ARRAY['invitationId', 'role']) = '{}'::jsonb
                AND jsonb_typeof(data->'invitationId') = 'string'
                AND (((data->>'invitationId')::uuid)::text) = (data->>'invitationId')
                AND jsonb_typeof(data->'role') = 'string'
                AND data->>'role' IN ('owner', 'admin', 'operator', 'auditor')
            WHEN event_type = 'invitation.created' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'role'
                AND (data - 'role') = '{}'::jsonb
                AND jsonb_typeof(data->'role') = 'string'
                AND data->>'role' IN ('owner', 'admin', 'operator', 'auditor')
            WHEN event_type IN ('recovery.address.changed', 'recovery.address.registered', 'user.authenticated') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_user_id = subject_id
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'recovery.request.unknown' THEN
                actor_user_id IS NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type IN ('recovery.token.consumed', 'recovery.token.failed', 'recovery.token.issued', 'user.bootstrapped') THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'user.display-name.changed' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'mutation'
                AND (data - 'mutation') = '{}'::jsonb
                AND jsonb_typeof(data->'mutation') = 'string'
                AND data->>'mutation' IN ('set', 'cleared')
        END) IS TRUE
    END
) NOT VALID;

-- Pre-authorised enrolment.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_preauthorized_enrolment_check CHECK (
    CASE
        WHEN event_type NOT IN ('device.enrollment.preauthorization.list-refused', 'device.enrollment.preauthorization.listed',
                'device.enrollment.preauthorization.mint-refused', 'device.enrollment.preauthorization.minted',
                'device.enrollment.preauthorization.revoke-refused', 'device.enrollment.preauthorization.revoked') THEN true
        ELSE (CASE
            WHEN event_type = 'device.enrollment.preauthorization.list-refused' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND data->'reason' = '"authority-refused"'::jsonb
            WHEN event_type = 'device.enrollment.preauthorization.listed' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'resultCount']
                AND (data - ARRAY['schemaVersion', 'resultCount']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'resultCount') = 'number'
                AND ((data->>'resultCount')::numeric) = trunc((data->>'resultCount')::numeric)
                AND ((data->>'resultCount')::numeric) >= 0::numeric
                AND ((data->>'resultCount')::numeric) <= 500::numeric
            WHEN event_type = 'device.enrollment.preauthorization.mint-refused' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' IN ('authority-refused', 'target-group-not-found', 'target-group-unavailable',
                    'expiry-refused')
            WHEN event_type = 'device.enrollment.preauthorization.minted' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'batchId']
                AND (data - ARRAY['schemaVersion', 'batchId']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'batchId') = 'string'
                AND (((data->>'batchId')::uuid)::text) = (data->>'batchId')
                AND ((data->>'batchId')::uuid) <> '00000000-0000-0000-0000-000000000000'::uuid
            WHEN event_type = 'device.enrollment.preauthorization.revoke-refused' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' IN ('authority-refused', 'authorization-not-found', 'terminal-state')
            WHEN event_type = 'device.enrollment.preauthorization.revoked' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'priorState']
                AND (data - ARRAY['schemaVersion', 'priorState']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'priorState') = 'string'
                AND data->>'priorState' IN ('active', 'reserved')
        END) IS TRUE
    END
) NOT VALID;

-- Agent enrolment, device keys and device lifecycle.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_lifecycle_check CHECK (
    CASE
        WHEN event_type NOT IN ('device.authentication.anomaly', 'device.authority.revoked', 'device.enrollment.approved',
                'device.enrollment.completed', 'device.enrollment.rejected', 'device.key.rotated',
                'device.retirement.completed', 'device.stopped-reporting', 'device.update-ring.assigned') THEN true
        ELSE (CASE
            WHEN event_type = 'device.authentication.anomaly' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition',
                    'deviceId', 'keyId', 'challengeId', 'operationId']
                AND (data - ARRAY['schemaVersion', 'anomalyClass', 'ceremony', 'expected', 'observed', 'disposition',
                    'deviceId', 'keyId', 'challengeId', 'operationId']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'deviceId') = 'string'
                AND (((data->>'deviceId')::uuid)::text) = (data->>'deviceId')
                AND ((data->>'deviceId')::uuid) = subject_id
                AND jsonb_typeof(data->'keyId') = 'string'
                AND (((data->>'keyId')::uuid)::text) = (data->>'keyId')
                AND ((data->>'anomalyClass' = 'session-challenge-unbound'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-bound-to-device-key'
                        AND data->>'observed' = 'challenge-not-bound-to-device-key')
                    OR (data->>'anomalyClass' = 'session-challenge-terminal'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-pending'
                        AND data->>'observed' = 'challenge-terminal')
                    OR (data->>'anomalyClass' = 'session-challenge-expired'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-unexpired'
                        AND data->>'observed' = 'challenge-expired')
                    OR (data->>'anomalyClass' = 'session-challenge-state-invalid'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'challenge-state-valid'
                        AND data->>'observed' = 'challenge-state-invalid')
                    OR (data->>'anomalyClass' = 'session-proof-verification-failed'
                        AND data->>'ceremony' = 'device-session'
                        AND data->>'expected' = 'proof-valid'
                        AND data->>'observed' = 'proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-current-proof-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'current-key-proof-valid'
                        AND data->>'observed' = 'current-key-proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-proposed-proof-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'proposed-key-proof-valid'
                        AND data->>'observed' = 'proposed-key-proof-invalid')
                    OR (data->>'anomalyClass' = 'rotation-proofs-verification-failed'
                        AND data->>'ceremony' = 'device-key-rotation'
                        AND data->>'expected' = 'current-and-proposed-key-proofs-valid'
                        AND data->>'observed' = 'current-and-proposed-key-proofs-invalid'))
                AND data->>'disposition' IN ('refused', 'tolerated')
                AND (data->>'disposition' <> 'tolerated'
                    OR data->>'anomalyClass' = 'session-challenge-expired')
                AND ((data->>'ceremony' = 'device-session'
                        AND jsonb_typeof(data->'challengeId') = 'string'
                        AND (((data->>'challengeId')::uuid)::text) = (data->>'challengeId')
                        AND data->'operationId' = 'null'::jsonb)
                    OR (data->>'ceremony' = 'device-key-rotation'
                        AND jsonb_typeof(data->'operationId') = 'string'
                        AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                        AND data->'challengeId' = 'null'::jsonb))
            WHEN event_type IN ('device.authority.revoked', 'device.enrollment.approved', 'device.enrollment.rejected') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type IN ('device.enrollment.completed', 'device.key.rotated', 'device.stopped-reporting') THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'device.retirement.completed' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'retiredCount'
                AND (data - 'retiredCount') = '{}'::jsonb
                AND jsonb_typeof(data->'retiredCount') = 'number'
                AND ((data->>'retiredCount')::bigint) > 0
            WHEN event_type = 'device.update-ring.assigned' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'ring'
                AND (data - 'ring') = '{}'::jsonb
                AND jsonb_typeof(data->'ring') = 'string'
                AND data->>'ring' IN ('canary', 'early', 'broad')
        END) IS TRUE
    END
) NOT VALID;

-- Homebrew inventory, containment and mirror assignment.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_homebrew_check CHECK (
    CASE
        WHEN event_type NOT IN ('homebrew-inventory-observation-accepted', 'homebrew.containment-recorded',
                'homebrew.containment-violation', 'homebrew.mirror-assignment.published') THEN true
        ELSE (CASE
            WHEN event_type = 'homebrew-inventory-observation-accepted' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'receiptId', 'collectedAt', 'acceptedAt', 'projectionOutcome']
                AND (data - ARRAY['schemaVersion', 'receiptId', 'collectedAt', 'acceptedAt',
                    'projectionOutcome']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'receiptId') = 'string'
                AND ((data->>'receiptId')::uuid) IS NOT NULL
                AND jsonb_typeof(data->'collectedAt') = 'string'
                AND ((data->>'collectedAt')::timestamptz) IS NOT NULL
                AND jsonb_typeof(data->'acceptedAt') = 'string'
                AND ((data->>'acceptedAt')::timestamptz) = occurred_at
                AND jsonb_typeof(data->'projectionOutcome') = 'string'
                AND data->>'projectionOutcome' IN ('baseline', 'advanced-changed', 'advanced-unchanged', 'out-of-order')
            WHEN event_type = 'homebrew.containment-recorded' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['executionId', 'outcome']
                AND (data - ARRAY['executionId', 'outcome']) = '{}'::jsonb
                AND jsonb_typeof(data->'executionId') = 'string'
                AND ((data->>'executionId')::uuid) IS NOT NULL
                AND jsonb_typeof(data->'outcome') = 'string'
                AND data->>'outcome' IN ('policy-unavailable-or-corrupt', 'target-denied',
                    'prediction-unavailable-or-ambiguous', 'predicted-member-denied', 'pre-state-changed',
                    'executed-contained', 'executed-with-admitted-divergence', 'execution-failed-contained')
            WHEN event_type = 'homebrew.containment-violation' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['executionId', 'outcome']
                AND (data - ARRAY['executionId', 'outcome']) = '{}'::jsonb
                AND jsonb_typeof(data->'executionId') = 'string'
                AND ((data->>'executionId')::uuid) IS NOT NULL
                AND jsonb_typeof(data->'outcome') = 'string'
                AND data->>'outcome' IN ('containment-breach', 'containment-unknown')
            WHEN event_type = 'homebrew.mirror-assignment.published' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND data = '{}'::jsonb
        END) IS TRUE
    END
) NOT VALID;

-- Operations and schedules.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_operation_check CHECK (
    CASE
        WHEN event_type NOT IN ('operation.cancelled', 'operation.created', 'operation.schedule.cancelled', 'operation.schedule.created',
                'operation.schedule.expired', 'operation.schedule.failed', 'operation.schedule.materialized',
                'operation.target.dead-lettered', 'operation.target.terminal') THEN true
        ELSE (CASE
            WHEN event_type IN ('operation.cancelled', 'operation.schedule.cancelled', 'operation.schedule.created') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'operation.created' THEN
                subject_id IS NOT NULL
                AND ((actor_user_id IS NOT NULL AND actor_device_id IS NULL)
                    OR (actor_user_id IS NULL AND actor_device_id IS NOT NULL))
                AND data = '{}'::jsonb
            WHEN event_type = 'operation.schedule.expired' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'reason'
                AND (data - 'reason') = '{}'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' = 'window-expired'
            WHEN event_type = 'operation.schedule.failed' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'reason'
                AND (data - 'reason') = '{}'::jsonb
                AND jsonb_typeof(data->'reason') = 'string'
                AND data->>'reason' IN ('creator-authority-unavailable', 'materialization-conflict')
            WHEN event_type = 'operation.schedule.materialized' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'operationId'
                AND (data - 'operationId') = '{}'::jsonb
                AND jsonb_typeof(data->'operationId') = 'string'
                AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
            WHEN event_type = 'operation.target.dead-lettered' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['operationId', 'deliveryAttemptId', 'terminalDisposition']
                AND (data - ARRAY['operationId', 'deliveryAttemptId', 'terminalDisposition']) = '{}'::jsonb
                AND jsonb_typeof(data->'operationId') = 'string'
                AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                AND jsonb_typeof(data->'deliveryAttemptId') = 'string'
                AND (((data->>'deliveryAttemptId')::uuid)::text) = (data->>'deliveryAttemptId')
                AND jsonb_typeof(data->'terminalDisposition') = 'string'
                AND data->>'terminalDisposition' = 'attempts-exhausted'
            WHEN event_type = 'operation.target.terminal' THEN
                actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['operationId', 'targetState', 'terminalDisposition']
                AND (data - ARRAY['operationId', 'targetState', 'terminalDisposition']) = '{}'::jsonb
                AND jsonb_typeof(data->'operationId') = 'string'
                AND (((data->>'operationId')::uuid)::text) = (data->>'operationId')
                AND jsonb_typeof(data->'targetState') = 'string'
                AND data->>'targetState' IN ('cancelled', 'expired', 'succeeded', 'failed', 'target-authority-revoked')
                AND jsonb_typeof(data->'terminalDisposition') = 'string'
                AND data->>'terminalDisposition' IN ('attempts-exhausted', 'authority-revoked',
                    'authority-revoked-postcondition-unavailable', 'cancelled', 'expired', 'failed', 'lease-lost',
                    'policy-changed', 'policy-unavailable', 'succeeded')
        END) IS TRUE
    END
) NOT VALID;

-- Retention, exports, diagnostics, onboarding and the first start.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_housekeeping_check CHECK (
    CASE
        WHEN event_type NOT IN ('diagnostics.levels.changed', 'export.downloaded', 'export.materialized', 'foundation.started',
                'onboarding.dismissed', 'retention.maintenance.completed', 'retention.policy.changed') THEN true
        ELSE (CASE
            WHEN event_type = 'diagnostics.levels.changed' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['scope', 'mutation']
                AND (data - ARRAY['scope', 'mutation']) = '{}'::jsonb
                AND jsonb_typeof(data->'scope') = 'string'
                AND jsonb_typeof(data->'mutation') = 'string'
                AND data->>'mutation' IN ('set', 'cleared')
                AND ((data->>'scope' = 'fleet' AND subject_id IS NULL)
                    OR (data->>'scope' IN ('device', 'group') AND subject_id IS NOT NULL))
            WHEN event_type IN ('export.downloaded', 'export.materialized') THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'foundation.started' THEN
                actor_user_id IS NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'onboarding.dismissed' THEN
                actor_user_id IS NOT NULL
                AND subject_id = actor_user_id
                AND actor_device_id IS NULL
                AND data = '{}'::jsonb
            WHEN event_type = 'retention.maintenance.completed' THEN
                actor_user_id IS NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'runId', 'class', 'cutoffAt', 'affectedCount', 'completedAt']
                AND (data - ARRAY['schemaVersion', 'runId', 'class', 'cutoffAt', 'affectedCount',
                    'completedAt']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'runId') = 'string'
                AND (((data->>'runId')::uuid)::text) = (data->>'runId')
                AND jsonb_typeof(data->'class') = 'string'
                AND data->>'class' IN ('raw-inventory-evidence', 'normalized-inventory-history', 'audit-events',
                    'transient-auth-device-state', 'ade-minimum-refusals', 'command-output',
                    'operation-delivery-attempts', 'operations')
                AND jsonb_typeof(data->'cutoffAt') = 'string'
                AND data->>'cutoffAt' ~ 'Z$'
                AND ((data->>'cutoffAt')::timestamptz) IS NOT NULL
                AND jsonb_typeof(data->'affectedCount') = 'number'
                AND ((data->>'affectedCount')::bigint) >= 0
                AND jsonb_typeof(data->'completedAt') = 'string'
                AND data->>'completedAt' ~ 'Z$'
                AND ((data->>'completedAt')::timestamptz) = occurred_at
                AND ((data->>'cutoffAt')::timestamptz) <= ((data->>'completedAt')::timestamptz)
            WHEN event_type = 'retention.policy.changed' THEN
                actor_user_id IS NOT NULL
                AND subject_id IS NULL
                AND actor_device_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'revision'
                AND (data - 'revision') = '{}'::jsonb
                AND jsonb_typeof(data->'revision') = 'number'
                AND ((data->>'revision')::numeric) = trunc((data->>'revision')::numeric)
                AND ((data->>'revision')::numeric) >= 1::numeric
                AND ((data->>'revision')::numeric) <= '18446744073709551615'::numeric
        END) IS TRUE
    END
) NOT VALID;

-- MDM push and enrolment alarms, and a profile removal request.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_alarm_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.bootstrap-token.missing', 'mdm.enrolment.inactive', 'mdm.profile-removal.requested',
                'mdm.push-certificate.expiring', 'mdm.push-certificate.rejected', 'mdm.push.routing-failure',
                'mdm.push.token-dead') THEN true
        ELSE (CASE
            WHEN event_type = 'mdm.bootstrap-token.missing' THEN
                actor_user_id IS NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'missingSince'
                AND (data - 'missingSince') = '{}'::jsonb
                AND jsonb_typeof(data->'missingSince') = 'string'
                AND data->>'missingSince' ~ 'Z$'
                AND ((data->>'missingSince')::timestamptz) IS NOT NULL
                AND ((data->>'missingSince')::timestamptz) <= occurred_at
            WHEN event_type = 'mdm.enrolment.inactive' THEN
                actor_user_id IS NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ? 'inactivityStartedAt'
                AND (data - 'inactivityStartedAt') = '{}'::jsonb
                AND jsonb_typeof(data->'inactivityStartedAt') = 'string'
                AND data->>'inactivityStartedAt' ~ 'Z$'
                AND ((data->>'inactivityStartedAt')::timestamptz) IS NOT NULL
                AND ((data->>'inactivityStartedAt')::timestamptz) <= occurred_at
            WHEN event_type = 'mdm.profile-removal.requested' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['payloadIdentifier', 'commandUuid']
                AND (data - ARRAY['payloadIdentifier', 'commandUuid']) = '{}'::jsonb
                AND jsonb_typeof(data->'payloadIdentifier') = 'string'
                AND octet_length(data->>'payloadIdentifier') >= 1
                AND octet_length(data->>'payloadIdentifier') <= 1024
                AND jsonb_typeof(data->'commandUuid') = 'string'
                AND (((data->>'commandUuid')::uuid)::text) = (data->>'commandUuid')
            WHEN event_type = 'mdm.push-certificate.expiring' THEN
                actor_user_id IS NULL
                AND actor_device_id IS NULL
                AND subject_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['expiresAt', 'cause']
                AND (data - ARRAY['expiresAt', 'cause']) = '{}'::jsonb
                AND jsonb_typeof(data->'expiresAt') = 'string'
                AND data->>'expiresAt' ~ 'Z$'
                AND ((data->>'expiresAt')::timestamptz) IS NOT NULL
                AND jsonb_typeof(data->'cause') = 'string'
                AND data->>'cause' = 'renewal-window'
            WHEN event_type = 'mdm.push-certificate.rejected' THEN
                actor_user_id IS NULL
                AND actor_device_id IS NULL
                AND subject_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['expiresAt', 'cause']
                AND (data - ARRAY['expiresAt', 'cause']) = '{}'::jsonb
                AND jsonb_typeof(data->'expiresAt') = 'string'
                AND data->>'expiresAt' ~ 'Z$'
                AND ((data->>'expiresAt')::timestamptz) IS NOT NULL
                AND jsonb_typeof(data->'cause') = 'string'
                AND data->>'cause' = 'provider-rejected'
            WHEN event_type = 'mdm.push.routing-failure' THEN
                actor_user_id IS NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['topic', 'tokenUpdateTally']
                AND (data - ARRAY['topic', 'tokenUpdateTally']) = '{}'::jsonb
                AND jsonb_typeof(data->'topic') = 'string'
                AND data->>'topic' <> ''
                AND jsonb_typeof(data->'tokenUpdateTally') = 'number'
                AND ((data->>'tokenUpdateTally')::bigint) >= 1
            WHEN event_type = 'mdm.push.token-dead' THEN
                actor_user_id IS NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND data = '{}'::jsonb
        END) IS TRUE
    END
) NOT VALID;

-- Declarations, archived library items and group deletion.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_library_check CHECK (
    CASE
        WHEN event_type NOT IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.declaration.assigned', 'mdm.declaration.saved',
                'mdm.declaration.unassigned', 'mdm.declarative.enablement-requested',
                'mdm.declarative.sync-requested', 'mdm.profile.archived') THEN true
        ELSE (CASE
            WHEN event_type IN ('device-group.deleted', 'mdm.declaration.archived', 'mdm.profile.archived') THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND data = '{}'::jsonb
            WHEN event_type IN ('mdm.declaration.assigned', 'mdm.declaration.unassigned') THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'declarationId']
                AND (data - ARRAY['schemaVersion', 'declarationId']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'declarationId') = 'string'
                AND (((data->>'declarationId')::uuid)::text) = (data->>'declarationId')
                AND ((data->>'declarationId')::uuid) <> '00000000-0000-0000-0000-000000000000'::uuid
            WHEN event_type = 'mdm.declaration.saved' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'declarationId', 'revisionId', 'serverToken']
                AND (data - ARRAY['schemaVersion', 'declarationId', 'revisionId', 'serverToken']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'declarationId') = 'string'
                AND (((data->>'declarationId')::uuid)::text) = (data->>'declarationId')
                AND ((data->>'declarationId')::uuid) <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'revisionId') = 'string'
                AND (((data->>'revisionId')::uuid)::text) = (data->>'revisionId')
                AND ((data->>'revisionId')::uuid) <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'serverToken') = 'string'
                AND data->>'serverToken' ~ '^[0-9a-f]{64}$'
            WHEN event_type = 'mdm.declarative.enablement-requested' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'commandUuid', 'declarationsToken', 'newlyEnabled', 'irreversible']
                AND (data - ARRAY['schemaVersion', 'commandUuid', 'declarationsToken', 'newlyEnabled',
                    'irreversible']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'commandUuid') = 'string'
                AND (((data->>'commandUuid')::uuid)::text) = (data->>'commandUuid')
                AND ((data->>'commandUuid')::uuid) <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'declarationsToken') = 'string'
                AND data->>'declarationsToken' ~ '^[0-9a-f]{64}$'
                AND jsonb_typeof(data->'newlyEnabled') = 'boolean'
                AND data->'irreversible' = 'true'::jsonb
            WHEN event_type = 'mdm.declarative.sync-requested' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'commandUuid', 'declarationsToken']
                AND (data - ARRAY['schemaVersion', 'commandUuid', 'declarationsToken']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'commandUuid') = 'string'
                AND (((data->>'commandUuid')::uuid)::text) = (data->>'commandUuid')
                AND ((data->>'commandUuid')::uuid) <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data->'declarationsToken') = 'string'
                AND data->>'declarationsToken' ~ '^[0-9a-f]{64}$'
        END) IS TRUE
    END
) NOT VALID;

-- FileVault keys, escrow and rotation.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_filevault_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.filevault.anomaly-resolved', 'mdm.filevault.escrow-anomaly', 'mdm.filevault.escrow-key-created',
                'mdm.filevault.escrow-key-rotated', 'mdm.filevault.prk-escrow-rejected',
                'mdm.filevault.prk-escrowed', 'mdm.filevault.prk-revealed', 'mdm.filevault.prk-shredded',
                'mdm.filevault.reveal-burst', 'mdm.filevault.rotation-completed', 'mdm.filevault.rotation-failed',
                'mdm.filevault.rotation-requested') THEN true
        ELSE (CASE
            WHEN event_type = 'mdm.filevault.anomaly-resolved' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'anomalyAuditId']
                AND (data - ARRAY['schemaVersion', 'anomalyAuditId']) = '{}'::jsonb
                AND jsonb_typeof(data->'anomalyAuditId') = 'string'
                AND data->>'anomalyAuditId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            WHEN event_type = 'mdm.filevault.escrow-anomaly' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND data->>'reason' IN ('cross_device_replay', 'third_prk', 'unexpected_secret_key', 'unbound_rotate_result',
                    'reveal_burst', 'decrypt_panic')
            WHEN event_type = 'mdm.filevault.escrow-key-created' THEN
                actor_device_id IS NULL
                AND subject_id IS NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'epoch']
                AND (data - ARRAY['schemaVersion', 'epoch']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'epoch')
            WHEN event_type = 'mdm.filevault.escrow-key-rotated' THEN
                actor_device_id IS NULL
                AND subject_id IS NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'epoch', 'previousEpoch']
                AND (data - ARRAY['schemaVersion', 'epoch', 'previousEpoch']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'epoch')
                AND brewmdm_filevault_positive_bigint(data->'previousEpoch')
            WHEN event_type = 'mdm.filevault.prk-escrow-rejected' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND data->>'reason' IN ('malformed_cms', 'algorithm_refused', 'unknown_recipient', 'decrypt_failed',
                    'device_mismatch', 'cross_device_replay', 'oversize', 'unbound_rotate_result',
                    'unexpected_secret_key', 'escrow_capacity_exceeded')
            WHEN event_type = 'mdm.filevault.prk-escrowed' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'prkGeneration', 'source', 'epoch']
                AND (data - ARRAY['schemaVersion', 'prkGeneration', 'source', 'epoch']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'prkGeneration')
                AND brewmdm_filevault_positive_bigint(data->'epoch')
                AND data->>'source' IN ('security_info', 'rotate_result')
            WHEN event_type = 'mdm.filevault.prk-revealed' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'prkGeneration', 'fallbackGeneration', 'reasonCode']
                AND (data - ARRAY['schemaVersion', 'prkGeneration', 'fallbackGeneration', 'reasonCode']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'prkGeneration')
                AND (data->'fallbackGeneration' = 'null'::jsonb
                    OR brewmdm_filevault_positive_bigint(data->'fallbackGeneration'))
                AND data->>'reasonCode' IN ('user_locked_out', 'device_recovery', 'security_investigation', 'other')
            WHEN event_type = 'mdm.filevault.prk-shredded' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'prkGeneration', 'reason']
                AND (data - ARRAY['schemaVersion', 'prkGeneration', 'reason']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'prkGeneration')
                AND data->>'reason' IN ('confirmed_newer', 'previous_expired', 'erase_acknowledged', 'retention_expired',
                    'anomaly_resolved')
            WHEN event_type = 'mdm.filevault.reveal-burst' THEN
                actor_device_id IS NULL
                AND subject_id IS NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'reason']
                AND (data - ARRAY['schemaVersion', 'reason']) = '{}'::jsonb
                AND data->>'reason' = 'reveal_burst'
            WHEN event_type = 'mdm.filevault.rotation-completed' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'toGeneration']
                AND (data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'toGeneration']) = '{}'::jsonb
                AND jsonb_typeof(data->'rotationId') = 'string'
                AND data->>'rotationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data->'fromGeneration')
                AND brewmdm_filevault_positive_bigint(data->'toGeneration')
            WHEN event_type = 'mdm.filevault.rotation-failed' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'failure']
                AND (data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration', 'failure']) = '{}'::jsonb
                AND jsonb_typeof(data->'rotationId') = 'string'
                AND data->>'rotationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data->'fromGeneration')
                AND data->>'failure' IN ('command_failed', 'result_rejected', 'expired', 'enrolment_changed',
                    'unknown_outcome')
            WHEN event_type = 'mdm.filevault.rotation-requested' THEN
                actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'rotationId', 'fromGeneration']
                AND (data - ARRAY['schemaVersion', 'rotationId', 'fromGeneration']) = '{}'::jsonb
                AND jsonb_typeof(data->'rotationId') = 'string'
                AND data->>'rotationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND brewmdm_filevault_positive_bigint(data->'fromGeneration')
        END) IS TRUE
    END
) NOT VALID;

-- MDM profiles and layers.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_profile_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.correlation.resolved', 'mdm.layer.composer-paused', 'mdm.layer.composer-resumed',
                'mdm.layer.targeting-carried', 'mdm.layer.unit-rejected', 'mdm.profile.declarative-removal',
                'mdm.profile.filevault-saved', 'mdm.profile.generation-retired', 'mdm.profile.intent-saved',
                'mdm.profile.layer-composed', 'mdm.profile.pppc-saved', 'mdm.profile.route-reselected',
                'mdm.profile.route-selected') THEN true
        ELSE (CASE
            WHEN event_type = 'mdm.correlation.resolved' THEN
                actor_device_id IS NULL
                AND actor_user_id IS NOT NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
            WHEN event_type IN ('mdm.layer.composer-paused', 'mdm.layer.composer-resumed') THEN
                actor_device_id IS NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
            WHEN event_type IN ('mdm.layer.targeting-carried', 'mdm.layer.unit-rejected') THEN
                actor_device_id IS NULL
                AND actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
            WHEN event_type IN ('mdm.profile.declarative-removal', 'mdm.profile.generation-retired', 'mdm.profile.route-reselected') THEN
                subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND actor_user_id IS NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'generation', 'route']
                AND (data - ARRAY['schemaVersion', 'generation', 'route']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'generation') = 'number'
                AND data->>'generation' ~ '^[1-9][0-9]{0,18}$'
                AND ((data->>'generation')::numeric) <= 9223372036854775807
                AND data->>'route' IN ('imperative', 'declarative')
            WHEN event_type = 'mdm.profile.filevault-saved' THEN
                actor_user_id IS NOT NULL
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'generation', 'route']
                AND (data - ARRAY['schemaVersion', 'generation', 'route']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'generation')
                AND data->>'route' IN ('imperative', 'declarative')
            WHEN event_type IN ('mdm.profile.intent-saved', 'mdm.profile.pppc-saved', 'mdm.profile.route-selected') THEN
                subject_id IS NOT NULL
                AND actor_device_id IS NULL
                AND actor_user_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data ?& ARRAY['schemaVersion', 'generation', 'route']
                AND (data - ARRAY['schemaVersion', 'generation', 'route']) = '{}'::jsonb
                AND data->'schemaVersion' = '1'::jsonb
                AND jsonb_typeof(data->'generation') = 'number'
                AND data->>'generation' ~ '^[1-9][0-9]{0,18}$'
                AND ((data->>'generation')::numeric) <= 9223372036854775807
                AND data->>'route' IN ('imperative', 'declarative')
            WHEN event_type = 'mdm.profile.layer-composed' THEN
                actor_device_id IS NULL
                AND actor_user_id IS NULL
                AND subject_id IS NOT NULL
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND data ?& ARRAY['schemaVersion', 'generation', 'route', 'evaluationId', 'causes', 'causesTruncated',
                    'causesDigest']
                AND (data - ARRAY['schemaVersion', 'generation', 'route', 'evaluationId', 'causes', 'causesTruncated',
                    'causesDigest']) = '{}'::jsonb
                AND brewmdm_filevault_positive_bigint(data->'generation')
                AND data->>'route' IN ('imperative', 'declarative')
                AND jsonb_typeof(data->'evaluationId') = 'string'
                AND data->>'evaluationId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND CASE WHEN jsonb_typeof(data->'causes') = 'array' THEN jsonb_array_length(data->'causes') <= 64 ELSE false END
                AND jsonb_typeof(data->'causesTruncated') = 'boolean'
                AND jsonb_typeof(data->'causesDigest') = 'string'
                AND data->>'causesDigest' ~ '^[0-9a-f]{64}$'
        END) IS TRUE
    END
) NOT VALID;

-- Automated enrolment onboarding.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_mdm_ade_onboarding_check CHECK (
    CASE
        WHEN event_type NOT IN ('mdm.ade.onboarding.abandoned', 'mdm.ade.onboarding.candidate-validated', 'mdm.ade.onboarding.completed',
                'mdm.ade.onboarding.refused', 'mdm.ade.onboarding.started') THEN true
        ELSE (actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND subject_id::text = (data->>'recordId')
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['sessionId', 'recordId', 'reason']
            AND (data - ARRAY['sessionId', 'recordId', 'reason']) = '{}'::jsonb
            AND jsonb_typeof(data->'sessionId') = 'string'
            AND jsonb_typeof(data->'recordId') = 'string'
            AND data->>'sessionId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND data->>'recordId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
            AND data->>'reason' IN ('accepted', 'invalid-request', 'upload-invalid', 'stale', 'pending', 'server-change',
                'acknowledgment-required', 'custody-unavailable', 'provider-unavailable', 'rate-limited')) IS TRUE
    END
) NOT VALID;

-- Device messages, directory assignment and operator details.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_device_message_and_directory_check CHECK (
    CASE
        WHEN event_type NOT IN ('device-message.sent', 'mdm.directory-assignment.ended', 'mdm.directory-assignment.set',
                'mdm.operator-details.changed') THEN true
        ELSE (CASE
            WHEN event_type = 'device-message.sent' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND (data - ARRAY['schemaVersion', 'targetKind', 'targetId']) = '{}'::jsonb
                AND data->>'targetKind' IN ('device', 'group')
                AND jsonb_typeof(data->'targetId') = 'string'
                AND data->>'targetId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'targetId' <> '00000000-0000-0000-0000-000000000000'
            WHEN event_type = 'mdm.directory-assignment.ended' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND (data - ARRAY['schemaVersion', 'assignmentId', 'reason']) = '{}'::jsonb
                AND jsonb_typeof(data->'assignmentId') = 'string'
                AND data->>'assignmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'assignmentId' <> '00000000-0000-0000-0000-000000000000'
                AND data->>'reason' IN ('reassigned', 'retired', 'cleared')
            WHEN event_type = 'mdm.directory-assignment.set' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND (data - ARRAY['schemaVersion', 'assignmentId', 'source']) = '{}'::jsonb
                AND jsonb_typeof(data->'assignmentId') = 'string'
                AND data->>'assignmentId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                AND data->>'assignmentId' <> '00000000-0000-0000-0000-000000000000'
                AND data->>'source' IN ('enrolment', 'manual')
            WHEN event_type = 'mdm.operator-details.changed' THEN
                actor_user_id IS NOT NULL
                AND actor_user_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND actor_device_id IS NULL
                AND subject_id IS NOT NULL
                AND subject_id <> '00000000-0000-0000-0000-000000000000'::uuid
                AND jsonb_typeof(data) = 'object'
                AND data->'schemaVersion' = '1'::jsonb
                AND (data - ARRAY['schemaVersion', 'fields']) = '{}'::jsonb
                AND data->'fields' IN ('["assetTag"]'::jsonb, '["department"]'::jsonb, '["location"]'::jsonb,
                    '["assetTag", "department"]'::jsonb, '["assetTag", "location"]'::jsonb,
                    '["department", "location"]'::jsonb, '["assetTag", "department", "location"]'::jsonb,
                    '["logicalName"]'::jsonb)
        END) IS TRUE
    END
) NOT VALID;

-- Activation of a policy: by a person with no data, or by an API token whose
-- facts are in the data. Resources that the same token applies.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_fleet_config_apply_check;
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_fleet_config_apply_check CHECK (
    CASE
        WHEN event_type NOT IN ('fleet-config.resource.applied', 'policy.activated') THEN true
        WHEN event_type = 'policy.activated' AND data = '{}'::jsonb THEN
            actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
        ELSE (actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NOT NULL
            AND jsonb_typeof(data) = 'object'
            AND data->'schemaVersion' = '1'::jsonb
            AND data->>'actorKind' = 'api-token'
            AND data->>'tokenScope' = 'fleet-config:apply'
            AND jsonb_typeof(data->'tokenId') = 'string'
            AND data->>'tokenId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
            AND ((event_type = 'policy.activated'
                    AND data ?& ARRAY['schemaVersion', 'actorKind', 'tokenId', 'tokenScope']
                    AND (data - ARRAY['schemaVersion', 'actorKind', 'tokenId', 'tokenScope']) = '{}'::jsonb)
                OR (event_type = 'fleet-config.resource.applied'
                    AND data ?& ARRAY['schemaVersion', 'actorKind', 'receiptId', 'tokenId', 'tokenScope', 'kind', 'key', 'action']
                    AND (data - ARRAY['schemaVersion', 'actorKind', 'receiptId', 'tokenId', 'tokenScope', 'kind', 'key', 'action']) = '{}'::jsonb
                    AND jsonb_typeof(data->'receiptId') = 'string'
                    AND data->>'receiptId' ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
                    AND data->>'kind' IN ('StaticGroup', 'DynamicGroup', 'Brewfile', 'ADEDefinition', 'ProfileAssignment')
                    AND data->>'action' IN ('create', 'update', 'delete', 'adopt')
                    AND (data->>'action' <> 'adopt' OR data->>'kind' <> 'Brewfile')
                    AND jsonb_typeof(data->'key') = 'string'
                    AND data->>'key' ~ '^[a-z0-9]([a-z0-9-]{0,126}[a-z0-9])?$'))) IS TRUE
    END
) NOT VALID;

-- A device never assigns a role. guard_role_evidence holds the rest of the rule.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_role_evidence_check CHECK (
    event_type NOT IN ('oidc.role-first-used', 'user.role-assigned') OR actor_device_id IS NULL
) NOT VALID;

-- A package category change had no rule of its own. These are the facts that
-- audit.NewPackageTaxonomyOverrideChanged writes: a person, no subject, and the
-- category sets before and after.
ALTER TABLE public.audit_events ADD CONSTRAINT audit_events_package_taxonomy_override_check CHECK (
    CASE
        WHEN event_type <> 'package.taxonomy.override.changed' THEN true
        ELSE (actor_user_id IS NOT NULL
            AND actor_device_id IS NULL
            AND subject_id IS NULL
            AND jsonb_typeof(data) = 'object'
            AND data ?& ARRAY['schemaVersion', 'kind', 'packageIdentity', 'beforeTags', 'afterTags', 'cleared']
            AND (data - ARRAY['schemaVersion', 'kind', 'packageIdentity', 'beforeTags', 'afterTags', 'cleared']) = '{}'::jsonb
            AND data->'schemaVersion' = '1'::jsonb
            AND jsonb_typeof(data->'kind') = 'string'
            AND data->>'kind' IN ('formula', 'cask')
            AND jsonb_typeof(data->'packageIdentity') = 'string'
            AND octet_length(data->>'packageIdentity') BETWEEN 1 AND 511
            AND CASE WHEN jsonb_typeof(data->'beforeTags') = 'array' THEN jsonb_array_length(data->'beforeTags') <= 256 ELSE false END
            AND CASE WHEN jsonb_typeof(data->'afterTags') = 'array' THEN jsonb_array_length(data->'afterTags') <= 256 ELSE false END
            AND NOT data @? 'strict $.beforeTags[*] ? (@.type() != "string" || !(@ like_regex "^[a-z][a-z0-9]*(-[a-z0-9]+)*$") || !(@ like_regex "^.{1,64}$"))'
            AND NOT data @? 'strict $.afterTags[*] ? (@.type() != "string" || !(@ like_regex "^[a-z][a-z0-9]*(-[a-z0-9]+)*$") || !(@ like_regex "^.{1,64}$"))'
            AND jsonb_typeof(data->'cleared') = 'boolean') IS TRUE
    END
) NOT VALID;
