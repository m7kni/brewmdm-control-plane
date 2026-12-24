-- All ages use the one cutoff supplied by the audit-events retention run. A
-- timestamp equal to the cutoff is still retained, like its source audit row.

-- name: DeleteExpiredNotificationDeliveries :one
WITH candidates AS MATERIALIZED (
    SELECT delivery.id
    FROM notification_deliveries AS delivery
    LEFT JOIN outbox_events AS intent ON intent.id = delivery.outbox_event_id
    WHERE delivery.created_at < sqlc.arg(cutoff_at)::timestamptz
      AND (delivery.delivered_at IS NULL OR delivery.delivered_at < sqlc.arg(cutoff_at)::timestamptz)
      AND (delivery.failed_at IS NULL OR delivery.failed_at < sqlc.arg(cutoff_at)::timestamptz)
      AND (
        (intent.id IS NULL AND COALESCE(delivery.delivered_at, delivery.failed_at) < sqlc.arg(cutoff_at)::timestamptz)
        OR (
            intent.topic = 'notification.delivery-requested'
            AND intent.payload->>'subscriptionId' = delivery.subscription_id::text
            AND intent.payload->>'eventRecordId' = delivery.event_record_id::text
            AND COALESCE(intent.delivered_at, intent.dead_lettered_at) < sqlc.arg(cutoff_at)::timestamptz
        )
      )
      AND NOT EXISTS (
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.payload->>'auditEventId' = delivery.event_record_id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
        UNION ALL
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.topic IN ('notification.delivery-requested', 'notification.fan-out-requested')
          AND pending.payload->>'eventRecordId' = delivery.event_record_id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
      )
    ORDER BY delivery.created_at, delivery.id
    LIMIT sqlc.arg(batch_size)::integer
), deleted AS (
    DELETE FROM notification_deliveries AS delivery
    USING candidates
    WHERE delivery.id = candidates.id
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- Delete an unreferenced terminal intent only. Separating this from receipt
-- deletion lets a one-row budget make progress without breaking a live link.
-- name: DeleteExpiredNotificationIntents :one
WITH candidates AS MATERIALIZED (
    SELECT intent.id
    FROM outbox_events AS intent
    WHERE intent.topic IN ('notification.delivery-requested', 'notification.fan-out-requested')
      AND COALESCE(intent.delivered_at, intent.dead_lettered_at) < sqlc.arg(cutoff_at)::timestamptz
      AND NOT EXISTS (SELECT 1 FROM notification_deliveries AS delivery WHERE delivery.outbox_event_id = intent.id)
      AND NOT EXISTS (SELECT 1 FROM outbox_delivery_receipts AS receipt WHERE receipt.delivery_id = intent.id)
    ORDER BY COALESCE(intent.delivered_at, intent.dead_lettered_at), intent.id
    LIMIT sqlc.arg(batch_size)::integer
), deleted AS (
    DELETE FROM outbox_events AS intent
    USING candidates
    WHERE intent.id = candidates.id
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- name: DeleteExpiredNotificationRateDrops :one
WITH candidates AS MATERIALIZED (
    SELECT receipt.id
    FROM notification_delivery_rate_drops AS receipt
    WHERE receipt.dropped_at < sqlc.arg(cutoff_at)::timestamptz
      AND NOT EXISTS (
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.payload->>'auditEventId' = receipt.event_record_id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
        UNION ALL
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.topic IN ('notification.delivery-requested', 'notification.fan-out-requested')
          AND pending.payload->>'eventRecordId' = receipt.event_record_id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
      )
    ORDER BY receipt.dropped_at, receipt.id
    LIMIT sqlc.arg(batch_size)::integer
), deleted AS (
    DELETE FROM notification_delivery_rate_drops AS receipt
    USING candidates
    WHERE receipt.id = candidates.id
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- name: DeleteExpiredNotificationRateWindows :one
WITH candidates AS MATERIALIZED (
    SELECT rate_window.window_started_at
    FROM notification_delivery_rate_windows AS rate_window
    WHERE rate_window.window_started_at < sqlc.arg(cutoff_at)::timestamptz
      AND NOT EXISTS (
        SELECT 1 FROM notification_delivery_rate_drops AS receipt
        WHERE receipt.window_started_at = rate_window.window_started_at
      )
    ORDER BY rate_window.window_started_at
    LIMIT sqlc.arg(batch_size)::integer
), deleted AS (
    DELETE FROM notification_delivery_rate_windows AS rate_window
    USING candidates
    WHERE rate_window.window_started_at = candidates.window_started_at
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- A sink that remains paused counts the drops since its pause began.
-- name: DeleteExpiredNotificationPausedDrops :one
WITH candidates AS MATERIALIZED (
    SELECT receipt.sink_id, receipt.event_record_id
    FROM notification_paused_drops AS receipt
    WHERE receipt.dropped_at < sqlc.arg(cutoff_at)::timestamptz
      AND NOT EXISTS (
        SELECT 1 FROM notification_sinks AS sink
        WHERE sink.id = receipt.sink_id AND sink.paused_at <= receipt.dropped_at
      )
      AND NOT EXISTS (
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.payload->>'auditEventId' = receipt.event_record_id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
        UNION ALL
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.topic IN ('notification.delivery-requested', 'notification.fan-out-requested')
          AND pending.payload->>'eventRecordId' = receipt.event_record_id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
      )
    ORDER BY receipt.dropped_at, receipt.sink_id, receipt.event_record_id
    LIMIT sqlc.arg(batch_size)::integer
), deleted AS (
    DELETE FROM notification_paused_drops AS receipt
    USING candidates
    WHERE (receipt.sink_id, receipt.event_record_id) = (candidates.sink_id, candidates.event_record_id)
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- An unexpired terminal intent, as well as a pending one, keeps its record.
-- name: DeleteExpiredNotificationEventRecords :one
WITH candidates AS MATERIALIZED (
    SELECT record.id
    FROM notification_event_records AS record
    WHERE record.occurred_at < sqlc.arg(cutoff_at)::timestamptz
      AND NOT EXISTS (SELECT 1 FROM notification_deliveries AS delivery WHERE delivery.event_record_id = record.id)
      AND NOT EXISTS (SELECT 1 FROM notification_delivery_rate_drops AS receipt WHERE receipt.event_record_id = record.id)
      AND NOT EXISTS (SELECT 1 FROM notification_paused_drops AS receipt WHERE receipt.event_record_id = record.id)
      AND NOT EXISTS (
        SELECT 1 FROM outbox_events AS pending
        WHERE pending.payload->>'auditEventId' = record.id::text
          AND pending.delivered_at IS NULL AND pending.dead_lettered_at IS NULL
      )
      AND NOT EXISTS (
        SELECT 1 FROM outbox_events AS intent
        WHERE intent.topic IN ('notification.delivery-requested', 'notification.fan-out-requested')
          AND intent.payload->>'eventRecordId' = record.id::text
      )
    ORDER BY record.occurred_at, record.id
    LIMIT sqlc.arg(batch_size)::integer
), deleted AS (
    DELETE FROM notification_event_records AS record
    USING candidates
    WHERE record.id = candidates.id
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;
