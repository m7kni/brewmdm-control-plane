-- name: ResolveDiagnosticsLevels :one
SELECT daemon_level, containment_level, root_helper_level, issued_at, expires_at, source
FROM (
    SELECT device_levels.daemon_level, device_levels.containment_level, device_levels.root_helper_level, device_levels.issued_at, device_levels.expires_at,
           'device'::text AS source, 1 AS precedence
    FROM device_diagnostics_levels AS device_levels
    WHERE device_levels.device_id = sqlc.arg(device_id) AND device_levels.expires_at > sqlc.arg(observed_at)
    UNION ALL
    SELECT
        CASE MIN(CASE group_levels.daemon_level WHEN 'error' THEN 1 WHEN 'info' THEN 2 ELSE 3 END)
            WHEN 1 THEN 'error' WHEN 2 THEN 'info' ELSE 'debug' END AS daemon_level,
        CASE MIN(CASE group_levels.containment_level WHEN 'error' THEN 1 WHEN 'info' THEN 2 ELSE 3 END)
            WHEN 1 THEN 'error' WHEN 2 THEN 'info' ELSE 'debug' END AS containment_level,
        CASE MIN(CASE group_levels.root_helper_level WHEN 'error' THEN 1 WHEN 'info' THEN 2 ELSE 3 END)
            WHEN 1 THEN 'error' WHEN 2 THEN 'info' ELSE 'debug' END AS root_helper_level,
        MAX(group_levels.issued_at) AS issued_at,
        MIN(group_levels.expires_at) AS expires_at,
        'group'::text AS source, 2 AS precedence
    FROM device_group_diagnostics_levels AS group_levels
    JOIN device_groups AS group_row ON group_row.id = group_levels.group_id
    JOIN device_group_memberships AS membership
      ON (membership.group_id, membership.revision) = (group_row.id, group_row.current_revision)
    WHERE membership.endpoint_id = sqlc.arg(device_id) AND group_levels.expires_at > sqlc.arg(observed_at)
    HAVING count(*) > 0
    UNION ALL
    SELECT fleet_levels.daemon_level, fleet_levels.containment_level, fleet_levels.root_helper_level, fleet_levels.issued_at, fleet_levels.expires_at,
           'fleet'::text AS source, 3 AS precedence
    FROM fleet_diagnostics_levels AS fleet_levels
    WHERE fleet_levels.singleton AND fleet_levels.expires_at > sqlc.arg(observed_at)
) AS live
ORDER BY precedence
LIMIT 1;

-- name: ResolveFleetDiagnosticsLevels :one
SELECT daemon_level, containment_level, root_helper_level, issued_at, expires_at
FROM fleet_diagnostics_levels
WHERE singleton AND expires_at > sqlc.arg(observed_at);

-- name: ResolveGroupDiagnosticsLevels :one
SELECT daemon_level, containment_level, root_helper_level, issued_at, expires_at
FROM device_group_diagnostics_levels
WHERE group_id = sqlc.arg(group_id) AND expires_at > sqlc.arg(observed_at);

-- name: UpsertFleetDiagnosticsLevels :exec
INSERT INTO fleet_diagnostics_levels (
    singleton, daemon_level, containment_level, root_helper_level, issued_at, expires_at, set_by_user_id
) VALUES (true, $1, $2, $3, $4, $5, $6)
ON CONFLICT (singleton) DO UPDATE SET
    daemon_level = EXCLUDED.daemon_level,
    containment_level = EXCLUDED.containment_level,
    root_helper_level = EXCLUDED.root_helper_level,
    issued_at = EXCLUDED.issued_at,
    expires_at = EXCLUDED.expires_at,
    set_by_user_id = EXCLUDED.set_by_user_id;

-- name: UpsertDeviceDiagnosticsLevels :exec
INSERT INTO device_diagnostics_levels (
    device_id, daemon_level, containment_level, root_helper_level, issued_at, expires_at, set_by_user_id
) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (device_id) DO UPDATE SET
    daemon_level = EXCLUDED.daemon_level,
    containment_level = EXCLUDED.containment_level,
    root_helper_level = EXCLUDED.root_helper_level,
    issued_at = EXCLUDED.issued_at,
    expires_at = EXCLUDED.expires_at,
    set_by_user_id = EXCLUDED.set_by_user_id;

-- name: UpsertGroupDiagnosticsLevels :exec
INSERT INTO device_group_diagnostics_levels (
    group_id, daemon_level, containment_level, root_helper_level, issued_at, expires_at, set_by_user_id
) VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (group_id) DO UPDATE SET
    daemon_level = EXCLUDED.daemon_level,
    containment_level = EXCLUDED.containment_level,
    root_helper_level = EXCLUDED.root_helper_level,
    issued_at = EXCLUDED.issued_at,
    expires_at = EXCLUDED.expires_at,
    set_by_user_id = EXCLUDED.set_by_user_id;

-- name: DeleteFleetDiagnosticsLevels :exec
DELETE FROM fleet_diagnostics_levels WHERE singleton;

-- name: DeleteDeviceDiagnosticsLevels :exec
DELETE FROM device_diagnostics_levels WHERE device_id = $1;

-- name: DeleteGroupDiagnosticsLevels :exec
DELETE FROM device_group_diagnostics_levels WHERE group_id = $1;

-- name: ActiveDiagnosticsDeviceExists :one
SELECT EXISTS(SELECT 1 FROM managed_endpoints WHERE id = $1 AND status = 'active');

-- name: DiagnosticsGroupExists :one
SELECT EXISTS(SELECT 1 FROM device_groups WHERE id = $1);
