-- brewmdm-migration: 210
-- from-digest: 980f832852d85aa1b3e7c73437bc3e73705f03b7fb72e246c7a18d07ce465436
-- to-digest: 616fd3f141bd0ef2154334afe455f863e2fc81d5d532e75a9a02b9cf5b83326c

-- Existing coverage rows were written only by automatic settlement. Commands
-- with no coverage stay unattributed; do not reconstruct it from history.
ALTER TABLE mdm_automatic_declarative_sync_coverage
    ADD COLUMN is_automatic boolean NOT NULL DEFAULT true;

-- New writers must state provenance. Keep the existing grants and cascade.
ALTER TABLE mdm_automatic_declarative_sync_coverage
    ALTER COLUMN is_automatic DROP DEFAULT;

-- Notification outbox conversion and retention.
ALTER TABLE outbox_events ADD COLUMN urgent boolean NOT NULL DEFAULT false;

DROP INDEX outbox_events_available_idx;
CREATE INDEX outbox_events_claim_idx
    ON outbox_events (urgent DESC, available_at, id)
    WHERE delivered_at IS NULL AND dead_lettered_at IS NULL;

ALTER TABLE outbox_events
    DROP CONSTRAINT outbox_events_topic_check,
    DROP CONSTRAINT outbox_events_payload_check;

-- Rewrite the address, not the receipt. This also moves leased, completed and
-- dead-lettered fan-outs without resetting the lease, attempts or timestamps.
UPDATE outbox_events
SET topic = 'notification.fan-out-requested', payload = payload - 'subscriptionId'
WHERE topic = 'notification.delivery-requested'
  AND payload->>'subscriptionId' = 'ffffffff-ffff-8fff-bfff-ffffffffffff';

ALTER TABLE outbox_events
    ADD CONSTRAINT outbox_events_topic_check CHECK (
        topic IN ('audit.event-recorded', 'report.digest-ready', 'notification.delivery-requested', 'notification.fan-out-requested')
    ),
    ADD CONSTRAINT outbox_events_payload_check CHECK (
        jsonb_typeof(payload) = 'object'
        AND CASE topic
            WHEN 'audit.event-recorded' THEN payload ? 'auditEventId' AND jsonb_typeof(payload->'auditEventId') = 'string' AND payload - 'auditEventId' = '{}'::jsonb AND ((payload->>'auditEventId')::uuid)::text = payload->>'auditEventId' AND (payload->>'auditEventId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            WHEN 'report.digest-ready' THEN payload ? 'reportDigestId' AND jsonb_typeof(payload->'reportDigestId') = 'string' AND payload - 'reportDigestId' = '{}'::jsonb AND ((payload->>'reportDigestId')::uuid)::text = payload->>'reportDigestId' AND (payload->>'reportDigestId')::uuid <> '00000000-0000-0000-0000-000000000000'::uuid
            WHEN 'notification.delivery-requested' THEN payload ?& ARRAY['subscriptionId','eventRecordId'] AND payload - ARRAY['subscriptionId','eventRecordId'] = '{}'::jsonb AND jsonb_typeof(payload->'subscriptionId') = 'string' AND jsonb_typeof(payload->'eventRecordId') = 'string' AND ((payload->>'subscriptionId')::uuid)::text = payload->>'subscriptionId' AND ((payload->>'eventRecordId')::uuid)::text = payload->>'eventRecordId' AND payload->>'subscriptionId' <> 'ffffffff-ffff-8fff-bfff-ffffffffffff'
            -- Keep the former column's UUID domain, even for a row the typed consumer would reject.
            WHEN 'notification.fan-out-requested' THEN payload ? 'eventRecordId' AND jsonb_typeof(payload->'eventRecordId') = 'string' AND payload - 'eventRecordId' = '{}'::jsonb AND ((payload->>'eventRecordId')::uuid)::text = payload->>'eventRecordId'
            ELSE false
        END
    );

CREATE INDEX retention_notification_intent_candidates_idx
    ON outbox_events ((COALESCE(delivered_at, dead_lettered_at)), id)
    WHERE topic IN ('notification.delivery-requested', 'notification.fan-out-requested');
CREATE INDEX retention_notification_intent_record_idx
    ON outbox_events ((payload->>'eventRecordId'))
    WHERE topic IN ('notification.delivery-requested', 'notification.fan-out-requested');
CREATE INDEX retention_notification_delivery_candidates_idx
    ON notification_deliveries (created_at, id);
CREATE INDEX retention_notification_delivery_record_idx
    ON notification_deliveries (event_record_id);
CREATE INDEX retention_notification_rate_drop_candidates_idx
    ON notification_delivery_rate_drops (dropped_at, id);
CREATE INDEX retention_notification_rate_drop_window_idx
    ON notification_delivery_rate_drops (window_started_at);
CREATE INDEX retention_notification_rate_drop_record_idx
    ON notification_delivery_rate_drops (event_record_id);
CREATE INDEX retention_notification_paused_drop_candidates_idx
    ON notification_paused_drops (dropped_at, sink_id, event_record_id);
CREATE INDEX retention_notification_paused_drop_record_idx
    ON notification_paused_drops (event_record_id);
CREATE INDEX retention_notification_event_record_candidates_idx
    ON notification_event_records (occurred_at, id);

-- The application already has outbox DELETE. Do not alter audit grants or
-- broaden subscription/sink deletion, cascades, or notification audit custody.
GRANT DELETE ON notification_deliveries, notification_delivery_rate_drops, notification_delivery_rate_windows,
    notification_paused_drops, notification_event_records TO brewmdm_app;

-- PostgreSQL refuses this step atomically if any endpoint lacks either value.
-- Do not classify an endpoint from inventory or alter an existing binding.
ALTER TABLE managed_endpoints
    ALTER COLUMN platform SET NOT NULL,
    ALTER COLUMN homebrew_prefix SET NOT NULL;
