-- name: UpsertRuntimeSurfaceStatus :one
INSERT INTO device_runtime_surface_status (device_id, state, reported_at, updated_at)
VALUES ($1, $2, $3, clock_timestamp())
ON CONFLICT (device_id) DO UPDATE
SET state = EXCLUDED.state, reported_at = EXCLUDED.reported_at, updated_at = EXCLUDED.updated_at
WHERE device_runtime_surface_status.reported_at < EXCLUDED.reported_at
RETURNING state, reported_at, updated_at;
