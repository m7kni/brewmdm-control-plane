-- name: InsertInventoryEndpointAvailabilityRows :exec
INSERT INTO catalogue_availability_endpoint_rows (
    device_id, observation_id, package_kind, package_identity, platform,
    architecture, status, bottle_tag, collected_at, accepted_at
)
SELECT sqlc.arg(device_id), sqlc.arg(observation_id), row.package_kind,
       row.package_identity, row.platform, row.architecture, row.status,
       row.bottle_tag, sqlc.arg(collected_at), sqlc.arg(accepted_at)
FROM jsonb_to_recordset(sqlc.arg(rows)::jsonb) AS row(
    package_kind text, package_identity text, platform text,
    architecture text, status text, bottle_tag text
);

-- name: GetCurrentInventoryPackage :one
SELECT device_id, kind, tap_key, token, observation_id, first_observed_at, facts
FROM device_homebrew_inventory_current_packages
WHERE device_id = sqlc.arg(device_id)
  AND kind = sqlc.arg(kind)
  AND tap_key = sqlc.arg(tap_key)
  AND token = sqlc.arg(token);
