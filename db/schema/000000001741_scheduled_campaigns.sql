-- #4803: a schedule for more devices than one operation may name starts a campaign
-- with one stage. Exactly one of operation_id and campaign_id names what a
-- materialized schedule started.
ALTER TABLE public.operation_schedules
    ADD COLUMN campaign_id uuid,
    DROP CONSTRAINT operation_schedules_check2,
    ADD CONSTRAINT operation_schedules_started_check
    CHECK (num_nonnulls(operation_id, campaign_id) = CASE WHEN state = 'materialized' THEN 1 ELSE 0 END);
ALTER TABLE public.operation_schedule_materialization_receipts
    ADD COLUMN campaign_id uuid,
    DROP CONSTRAINT operation_schedule_materialization_receipts_check,
    ADD CONSTRAINT operation_schedule_materialization_receipts_started_check
    CHECK (num_nonnulls(operation_id, campaign_id) = CASE WHEN outcome = 'materialized' THEN 1 ELSE 0 END);
GRANT UPDATE (campaign_id) ON public.operation_schedules TO brewmdm_app;

-- A schedule may upgrade a cask, so its campaign keeps the same choice.
ALTER TABLE public.operation_campaigns
    ADD COLUMN cask_upgrade_policy text,
    DROP CONSTRAINT operation_campaigns_check3,
    ADD CONSTRAINT operation_campaigns_cask_upgrade_policy_check CHECK (
        (command_kind = 'homebrew-upgrade' AND package_kind = 'cask'
            AND cask_upgrade_policy IS NOT NULL
            AND cask_upgrade_policy IN ('skip-self-updating', 'include-self-updating'))
        OR
        (((package_kind = 'formula' AND command_kind IN ('homebrew-install', 'homebrew-upgrade'))
            OR command_kind = 'homebrew-uninstall')
            AND cask_upgrade_policy IS NULL)
    );

-- The audit event of the schedule names the operation or the campaign.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_operation_check;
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
                AND (data ? 'operationId') <> (data ? 'campaignId')
                AND (data - ARRAY['operationId', 'campaignId']) = '{}'::jsonb
                AND jsonb_typeof(COALESCE(data->'operationId', data->'campaignId')) = 'string'
                AND ((COALESCE(data->>'operationId', data->>'campaignId')::uuid)::text) = COALESCE(data->>'operationId', data->>'campaignId')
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
