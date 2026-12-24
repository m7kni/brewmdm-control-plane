-- Delivery ID is the primary key. The audit event foreign key cascades
-- independently when a delivered event ages out.
CREATE INDEX outbox_delivery_receipts_audit_event_idx ON outbox_delivery_receipts (audit_event_id);

-- The oldest diagnostic batch and its cascades must be found without
-- scanning the fleet while the instance usage row is locked.
CREATE INDEX endpoint_log_batches_expiry_idx ON endpoint_log_stream_batches (retention_class, received_at, id);
CREATE INDEX endpoint_log_refusals_expiry_idx ON endpoint_log_stream_refused_receipts (retention_class, received_at, id);
CREATE INDEX endpoint_log_records_batch_idx ON endpoint_log_stream_records (batch_id);
CREATE INDEX endpoint_log_losses_batch_idx ON endpoint_log_stream_loss_intervals (batch_id);
CREATE INDEX endpoint_log_audit_batch_idx ON endpoint_log_stream_audit_events (batch_id) WHERE batch_id IS NOT NULL;
CREATE INDEX endpoint_log_audit_expiry_idx ON endpoint_log_stream_audit_events (occurred_at, id);

-- Keep the housekeeping predicate from fragment 1721. Only the three
-- maintenance class names already accepted by the receipt table are added.
-- As in 1721, do not scan historical audit rows under the DDL lock.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_housekeeping_check;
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
                    'operation-delivery-attempts', 'operations', 'command-analytics',
                    'endpoint-log-diagnostic', 'endpoint-log-audit')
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
