-- name: GetMDMADEDeviceSyncCursor :one
SELECT credential_version, cursor_value, cursor_observed_at
FROM mdm_ade_sync_state WHERE server_id = $1;

-- name: ListMDMADEDevices :many
SELECT serial_number, document, effective_second, effective_nanosecond, deleted
FROM mdm_ade_devices WHERE server_id = $1
ORDER BY serial_number LIMIT $2 OFFSET $3;

-- name: GetMDMADEProfile :one
SELECT platform, os_major, os_minor, definition
FROM mdm_ade_profiles WHERE server_id = $1 AND profile_uuid = $2;

-- name: ListMDMADEProfileAssignments :many
SELECT serial_number, state, attempt, observed_at
FROM mdm_ade_profile_assignments WHERE server_id = $1 AND profile_uuid = $2
ORDER BY serial_number LIMIT $3 OFFSET $4;
