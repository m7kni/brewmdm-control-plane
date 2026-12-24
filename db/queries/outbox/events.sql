-- name: EnqueueOutboxEvent :one
INSERT INTO outbox_events (topic, payload, created_at, available_at)
VALUES (sqlc.arg(topic), sqlc.arg(payload), sqlc.arg(created_at), sqlc.arg(available_at))
RETURNING id;

-- name: LockAuditOutboxDelivery :one
SELECT event.id, audit.id AS audit_event_id
FROM outbox_events AS event
JOIN audit_events AS audit
  ON audit.id = (event.payload->>'auditEventId')::uuid
WHERE event.id = sqlc.arg(delivery_id)
  AND event.topic = 'audit.event-recorded'
  AND audit.id = sqlc.arg(audit_event_id)
FOR KEY SHARE OF event;

-- name: InsertOutboxDeliveryReceipt :one
INSERT INTO outbox_delivery_receipts (delivery_id, topic, audit_event_id, notified_at)
VALUES (sqlc.arg(delivery_id), 'audit.event-recorded', sqlc.arg(audit_event_id), sqlc.arg(notified_at))
ON CONFLICT (delivery_id) DO NOTHING
RETURNING delivery_id;

-- name: GetOutboxDeliveryReceipt :one
SELECT topic, audit_event_id
FROM outbox_delivery_receipts
WHERE delivery_id = sqlc.arg(delivery_id);

-- name: NotifyAuditOutboxDelivery :exec
SELECT pg_notify(
    'brewmdm_audit_event_recorded_v1',
    jsonb_build_object(
        'deliveryId', (sqlc.arg(delivery_id)::uuid)::text,
        'auditEventId', (sqlc.arg(audit_event_id)::uuid)::text
    )::text
);

-- name: MarkOutboxEventDelivered :one
UPDATE outbox_events
SET delivered_at = sqlc.arg(delivered_at), lease_until = NULL
WHERE id = sqlc.arg(id)
  AND lease_generation = sqlc.arg(lease_generation)
  AND lease_until > sqlc.arg(delivered_at)
  AND delivered_at IS NULL
  AND dead_lettered_at IS NULL
RETURNING id;

-- name: RemainingOutboxLeaseMicroseconds :one
SELECT floor(EXTRACT(epoch FROM (lease_until - clock_timestamp())) * 1000000)::bigint AS remaining_microseconds
FROM outbox_events
WHERE id = sqlc.arg(id)
  AND lease_generation = sqlc.arg(lease_generation)
  AND lease_until > clock_timestamp()
  AND delivered_at IS NULL
  AND dead_lettered_at IS NULL;

-- name: MarkOutboxEventUrgent :exec
UPDATE outbox_events
SET urgent = true
WHERE id = sqlc.arg(id);
