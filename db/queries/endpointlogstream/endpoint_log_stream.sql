-- name: InsertEndpointLogBatch :one
INSERT INTO endpoint_log_stream_batches (id, instance_id, device_id, batch_id, first_sequence, last_sequence, record_count, payload, batch_sha256, payload_sha256, loss_ledger_sha256, signature, retention_class, received_at, receipt_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING receipt_id, received_at;

-- name: ListEndpointLogRecords :many
SELECT occurred_at, component, event, stage, cause, disposition FROM endpoint_log_stream_records
WHERE instance_id = (SELECT instance_id FROM brewmdm_instance_identity WHERE singleton) AND device_id = $1 AND occurred_at >= $2 AND occurred_at < $3
ORDER BY occurred_at DESC LIMIT $4;
