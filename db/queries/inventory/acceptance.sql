-- name: LockInventoryInstance :one
SELECT instance_id
FROM brewmdm_instance_identity
WHERE singleton;

-- name: LockInventoryHead :one
SELECT observation_id, history_observation_id, collected_at, content_hash, accepted_at
FROM device_homebrew_inventory_heads
WHERE device_id = sqlc.arg(device_id)
FOR UPDATE;

-- name: InventoryPackagesChanged :one
SELECT EXISTS (
    SELECT 1
    FROM (
        SELECT kind, tap_key, token, facts, license
        FROM device_homebrew_inventory_current_packages
        WHERE device_id = sqlc.arg(device_id)
    ) AS previous
    FULL OUTER JOIN jsonb_to_recordset(sqlc.arg(packages)::jsonb)
        AS package(kind text, tap_key text, token text, facts jsonb, license text)
        ON (previous.kind, previous.tap_key, previous.token) =
           (package.kind, package.tap_key, package.token)
    WHERE previous.kind IS NULL
       OR package.kind IS NULL
       OR previous.facts IS DISTINCT FROM package.facts
       OR previous.license IS DISTINCT FROM package.license
) AS changed;

-- name: GetInventoryObservation :one
SELECT observation_id, collected_at, accepted_at, agent_version, homebrew_version,
       workbrew_version, content_hash, evidence_digest, became_current, projection_outcome,
       last_seen_collected_at, last_seen_accepted_at
FROM homebrew_inventory_observations
WHERE device_id = sqlc.arg(device_id)
  AND collected_at = sqlc.arg(collected_at);

-- name: InsertInventoryEvidenceDescriptor :exec
INSERT INTO homebrew_inventory_evidence_descriptors (
    device_id, evidence_digest, codec, raw_byte_length, created_at
) VALUES (
    sqlc.arg(device_id), sqlc.arg(evidence_digest), 'gzip', sqlc.arg(raw_byte_length), sqlc.arg(created_at)
)
ON CONFLICT (device_id, evidence_digest) DO NOTHING;

-- name: GetInventoryEvidenceDescriptor :one
SELECT codec, raw_byte_length
FROM homebrew_inventory_evidence_descriptors
WHERE device_id = sqlc.arg(device_id) AND evidence_digest = sqlc.arg(evidence_digest);

-- name: InsertInventoryEvidencePayload :exec
INSERT INTO homebrew_inventory_evidence_payloads (
    device_id, evidence_digest, compressed_payload, created_at
) VALUES (
    sqlc.arg(device_id), sqlc.arg(evidence_digest), sqlc.arg(compressed_payload), sqlc.arg(created_at)
)
ON CONFLICT (device_id, evidence_digest) DO NOTHING;

-- name: InsertInventoryObservation :exec
INSERT INTO homebrew_inventory_observations (
    device_id, observation_id, collected_at, accepted_at, agent_version, homebrew_version,
    workbrew_version, content_hash, evidence_digest, became_current, projection_outcome,
    last_seen_collected_at, last_seen_accepted_at
) VALUES (
    sqlc.arg(device_id), sqlc.arg(observation_id), sqlc.arg(collected_at), sqlc.arg(accepted_at),
    sqlc.arg(agent_version), sqlc.arg(homebrew_version), sqlc.narg(workbrew_version), sqlc.arg(content_hash),
    sqlc.arg(evidence_digest), sqlc.arg(became_current), sqlc.arg(projection_outcome),
    sqlc.arg(collected_at), sqlc.arg(accepted_at)
);

-- name: InsertInventoryHead :exec
INSERT INTO device_homebrew_inventory_heads (
    device_id, observation_id, history_observation_id, collected_at, content_hash, catalogue_metadata, accepted_at
) VALUES (
    sqlc.arg(device_id), sqlc.arg(observation_id), sqlc.arg(observation_id), sqlc.arg(collected_at),
    sqlc.arg(content_hash), sqlc.arg(catalogue_metadata), sqlc.arg(accepted_at)
);

-- name: AdvanceInventoryHead :exec
UPDATE device_homebrew_inventory_heads
SET observation_id = sqlc.arg(observation_id), history_observation_id = sqlc.arg(history_observation_id),
    collected_at = sqlc.arg(collected_at),
    content_hash = sqlc.arg(content_hash), catalogue_metadata = sqlc.arg(catalogue_metadata),
    accepted_at = sqlc.arg(accepted_at)
WHERE device_id = sqlc.arg(device_id);

-- name: UpsertInventoryCurrentPackages :exec
INSERT INTO device_homebrew_inventory_current_packages (
    device_id, kind, tap_key, token, observation_id, first_observed_at, facts, license
)
SELECT sqlc.arg(device_id), package.kind, package.tap_key, package.token,
       sqlc.arg(observation_id), sqlc.arg(first_observed_at), package.facts, package.license
FROM jsonb_to_recordset(sqlc.arg(packages)::jsonb)
    AS package(kind text, tap_key text, token text, facts jsonb, license text)
ON CONFLICT (device_id, kind, tap_key, token) DO UPDATE
SET observation_id = EXCLUDED.observation_id,
    facts = EXCLUDED.facts,
    license = EXCLUDED.license;

-- name: AdvanceInventoryHistoryLastSeen :execrows
UPDATE homebrew_inventory_observations
SET last_seen_collected_at = sqlc.arg(last_seen_collected_at),
    last_seen_accepted_at = sqlc.arg(last_seen_accepted_at)
WHERE device_id = sqlc.arg(device_id)
  AND observation_id = sqlc.arg(history_observation_id)
  AND projection_outcome IN ('baseline', 'advanced-changed')
  AND last_seen_collected_at <= sqlc.arg(last_seen_collected_at)
  AND last_seen_accepted_at <= sqlc.arg(last_seen_accepted_at);

-- name: InsertRemovedInventoryPackageChanges :exec
INSERT INTO device_homebrew_inventory_package_changes (
    device_id, after_observation_id, kind, tap_key, token, change_kind,
    before_observation_id, after_facts, before_facts
)
SELECT sqlc.arg(device_id), sqlc.arg(after_observation_id), previous.kind, previous.tap_key,
       previous.token, 'removed', sqlc.arg(before_observation_id), NULL, previous.facts
FROM device_homebrew_inventory_current_packages AS previous
LEFT JOIN jsonb_to_recordset(sqlc.arg(packages)::jsonb)
    AS package(kind text, tap_key text, token text, facts jsonb)
    ON (package.kind, package.tap_key, package.token) = (previous.kind, previous.tap_key, previous.token)
WHERE previous.device_id = sqlc.arg(device_id) AND package.kind IS NULL;

-- name: InsertAddedInventoryPackageChanges :exec
INSERT INTO device_homebrew_inventory_package_changes (
    device_id, after_observation_id, kind, tap_key, token, change_kind,
    before_observation_id, after_facts, before_facts
)
SELECT sqlc.arg(device_id), sqlc.arg(after_observation_id), package.kind, package.tap_key,
       package.token, 'added', NULL::uuid, package.facts, NULL::jsonb
FROM jsonb_to_recordset(sqlc.arg(packages)::jsonb)
    AS package(kind text, tap_key text, token text, facts jsonb)
LEFT JOIN device_homebrew_inventory_current_packages AS previous
    ON previous.device_id = sqlc.arg(device_id)
   AND (previous.kind, previous.tap_key, previous.token) = (package.kind, package.tap_key, package.token)
WHERE previous.device_id IS NULL;

-- name: InsertChangedInventoryPackageChanges :exec
INSERT INTO device_homebrew_inventory_package_changes (
    device_id, after_observation_id, kind, tap_key, token, change_kind,
    before_observation_id, after_facts, before_facts
)
SELECT sqlc.arg(device_id), sqlc.arg(after_observation_id), package.kind, package.tap_key,
       package.token, 'changed', sqlc.arg(before_observation_id), package.facts, previous.facts
FROM jsonb_to_recordset(sqlc.arg(packages)::jsonb)
    AS package(kind text, tap_key text, token text, facts jsonb)
JOIN device_homebrew_inventory_current_packages AS previous
    ON previous.device_id = sqlc.arg(device_id)
   AND (previous.kind, previous.tap_key, previous.token) = (package.kind, package.tap_key, package.token)
WHERE previous.facts IS DISTINCT FROM package.facts;

-- name: DeleteAbsentInventoryCurrentPackages :exec
DELETE FROM device_homebrew_inventory_current_packages
WHERE device_id = sqlc.arg(device_id)
  AND NOT EXISTS (
      SELECT 1
      FROM jsonb_to_recordset(sqlc.arg(packages)::jsonb)
          AS package(kind text, tap_key text, token text, facts jsonb)
      WHERE (package.kind, package.tap_key, package.token) =
          (device_homebrew_inventory_current_packages.kind,
           device_homebrew_inventory_current_packages.tap_key,
           device_homebrew_inventory_current_packages.token)
  );

-- name: RebuildInventoryPackageRollups :exec
WITH rollups AS (
INSERT INTO homebrew_inventory_package_rollups (
    kind, tap_key, token, devices_installed, outdated_devices, as_of
)
SELECT package.kind,
       package.tap_key,
       package.token,
       count(*) AS devices_installed,
       count(*) FILTER (WHERE COALESCE((package.facts->>'outdated')::boolean, false)) AS outdated_devices,
       max(observation.accepted_at) AS as_of
FROM device_homebrew_inventory_current_packages AS package
JOIN homebrew_inventory_observations AS observation
  ON (observation.device_id, observation.observation_id) = (package.device_id, package.observation_id)
GROUP BY package.kind, package.tap_key, package.token
ON CONFLICT (kind, tap_key, token) DO UPDATE
SET devices_installed = EXCLUDED.devices_installed,
    outdated_devices = EXCLUDED.outdated_devices,
    as_of = EXCLUDED.as_of
)
INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
SELECT package.kind,
       package.tap_key,
       package.token,
       CASE WHEN bool_or(
           package.kind = 'cask' OR EXISTS (
               SELECT 1
               FROM jsonb_array_elements(package.facts->'installed') AS installed(version)
               WHERE (installed.version->>'installedOnRequest')::boolean
           )
       ) THEN 'explicit' ELSE 'transitive' END
FROM device_homebrew_inventory_current_packages AS package
GROUP BY package.kind, package.tap_key, package.token
ON CONFLICT (kind, tap_key, token) DO UPDATE
SET installation = EXCLUDED.installation;

-- name: DeleteStaleInventoryPackageRollups :exec
WITH stale_classifications AS (
    DELETE FROM homebrew_inventory_package_installation_rollups AS classification
    WHERE NOT EXISTS (
        SELECT 1
        FROM device_homebrew_inventory_current_packages AS package
        WHERE (package.kind, package.tap_key, package.token) =
              (classification.kind, classification.tap_key, classification.token)
    )
)
DELETE FROM homebrew_inventory_package_rollups AS rollup
WHERE NOT EXISTS (
    SELECT 1
    FROM device_homebrew_inventory_current_packages AS package
    WHERE (package.kind, package.tap_key, package.token) =
          (rollup.kind, rollup.tap_key, rollup.token)
);

-- Incremental maintenance of the package rollups. RebuildInventoryPackageRollups
-- and DeleteStaleInventoryPackageRollups above stay as the oracle for the
-- incremental statements and as the repair path; the acceptance transaction
-- calls only the statements below. Every multi-row write is ordered by
-- (kind, tap_key, token) so concurrent writers take row locks in one order.

-- name: ApplyAddedInventoryPackageRollups :exec
-- Added packages are every current package of the device for a baseline and the
-- 'added' change rows of the observation otherwise. A device holds a package
-- at most once, so each added package adds exactly one device.
WITH added AS (
    SELECT package.kind, package.tap_key, package.token, package.facts
    FROM device_homebrew_inventory_current_packages AS package
    WHERE sqlc.arg(baseline)::boolean
      AND package.device_id = sqlc.arg(device_id)
    UNION ALL
    SELECT change.kind, change.tap_key, change.token, change.after_facts
    FROM device_homebrew_inventory_package_changes AS change
    WHERE NOT sqlc.arg(baseline)::boolean
      AND change.device_id = sqlc.arg(device_id)
      AND change.after_observation_id = sqlc.arg(observation_id)
      AND change.change_kind = 'added'
), counts AS (
    INSERT INTO homebrew_inventory_package_rollups (
        kind, tap_key, token, devices_installed, outdated_devices, as_of
    )
    SELECT added.kind,
           added.tap_key,
           added.token,
           1,
           CASE WHEN COALESCE((added.facts->>'outdated')::boolean, false) THEN 1 ELSE 0 END,
           sqlc.arg(accepted_at)::timestamptz
    FROM added
    ORDER BY added.kind, added.tap_key, added.token
    ON CONFLICT (kind, tap_key, token) DO UPDATE
    SET devices_installed = homebrew_inventory_package_rollups.devices_installed + 1,
        outdated_devices = homebrew_inventory_package_rollups.outdated_devices + EXCLUDED.outdated_devices,
        as_of = GREATEST(homebrew_inventory_package_rollups.as_of, EXCLUDED.as_of)
)
INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
SELECT added.kind,
       added.tap_key,
       added.token,
       CASE WHEN added.kind = 'cask' OR EXISTS (
           SELECT 1
           FROM jsonb_array_elements(added.facts->'installed') AS installed(version)
           WHERE (installed.version->>'installedOnRequest')::boolean
       ) THEN 'explicit' ELSE 'transitive' END
FROM added
ORDER BY added.kind, added.tap_key, added.token
ON CONFLICT (kind, tap_key, token) DO UPDATE
SET installation = 'explicit'
WHERE EXCLUDED.installation = 'explicit'
  AND homebrew_inventory_package_installation_rollups.installation <> 'explicit';

-- name: RecomputeChangedInventoryPackageRollups :exec
-- Packages with a 'changed' or 'removed' change row of this observation are
-- aggregated again over every device that holds them (the lookup index serves
-- the probe); a package no device holds any more loses both rollup rows.
WITH affected AS (
    SELECT change.kind, change.tap_key, change.token
    FROM device_homebrew_inventory_package_changes AS change
    WHERE change.device_id = sqlc.arg(device_id)
      AND change.after_observation_id = sqlc.arg(observation_id)
      AND change.change_kind IN ('changed', 'removed')
), counts AS (
    INSERT INTO homebrew_inventory_package_rollups (
        kind, tap_key, token, devices_installed, outdated_devices, as_of
    )
    SELECT package.kind,
           package.tap_key,
           package.token,
           count(*),
           count(*) FILTER (WHERE COALESCE((package.facts->>'outdated')::boolean, false)),
           max(observation.accepted_at)
    FROM affected
    JOIN device_homebrew_inventory_current_packages AS package
      ON (package.kind, package.tap_key, package.token) = (affected.kind, affected.tap_key, affected.token)
    JOIN homebrew_inventory_observations AS observation
      ON (observation.device_id, observation.observation_id) = (package.device_id, package.observation_id)
    GROUP BY package.kind, package.tap_key, package.token
    ORDER BY package.kind, package.tap_key, package.token
    ON CONFLICT (kind, tap_key, token) DO UPDATE
    SET devices_installed = EXCLUDED.devices_installed,
        outdated_devices = EXCLUDED.outdated_devices,
        as_of = EXCLUDED.as_of
    WHERE (homebrew_inventory_package_rollups.devices_installed,
           homebrew_inventory_package_rollups.outdated_devices,
           homebrew_inventory_package_rollups.as_of)
          IS DISTINCT FROM (EXCLUDED.devices_installed, EXCLUDED.outdated_devices, EXCLUDED.as_of)
), classifications AS (
    INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
    SELECT package.kind,
           package.tap_key,
           package.token,
           CASE WHEN bool_or(
               package.kind = 'cask' OR EXISTS (
                   SELECT 1
                   FROM jsonb_array_elements(package.facts->'installed') AS installed(version)
                   WHERE (installed.version->>'installedOnRequest')::boolean
               )
           ) THEN 'explicit' ELSE 'transitive' END
    FROM affected
    JOIN device_homebrew_inventory_current_packages AS package
      ON (package.kind, package.tap_key, package.token) = (affected.kind, affected.tap_key, affected.token)
    GROUP BY package.kind, package.tap_key, package.token
    ORDER BY package.kind, package.tap_key, package.token
    ON CONFLICT (kind, tap_key, token) DO UPDATE
    SET installation = EXCLUDED.installation
    WHERE homebrew_inventory_package_installation_rollups.installation IS DISTINCT FROM EXCLUDED.installation
), gone AS (
    SELECT affected.kind, affected.tap_key, affected.token
    FROM affected
    WHERE NOT EXISTS (
        SELECT 1
        FROM device_homebrew_inventory_current_packages AS package
        WHERE (package.kind, package.tap_key, package.token) =
              (affected.kind, affected.tap_key, affected.token)
    )
), stale_classifications AS (
    DELETE FROM homebrew_inventory_package_installation_rollups AS classification
    USING gone
    WHERE (classification.kind, classification.tap_key, classification.token) =
          (gone.kind, gone.tap_key, gone.token)
)
DELETE FROM homebrew_inventory_package_rollups AS rollup
USING gone
WHERE (rollup.kind, rollup.tap_key, rollup.token) = (gone.kind, gone.tap_key, gone.token);

-- name: AdvanceInventoryPackageRollupAsOf :exec
-- The device's upload moved every one of its current rows to the new
-- observation, so as_of rises for all of its packages. Only rows that lag are
-- written, and they are locked in key order first.
WITH lagging AS (
    SELECT rollup.kind, rollup.tap_key, rollup.token
    FROM homebrew_inventory_package_rollups AS rollup
    JOIN device_homebrew_inventory_current_packages AS package
      ON (package.kind, package.tap_key, package.token) = (rollup.kind, rollup.tap_key, rollup.token)
    WHERE package.device_id = sqlc.arg(device_id)
      AND rollup.as_of < sqlc.arg(accepted_at)::timestamptz
    ORDER BY rollup.kind, rollup.tap_key, rollup.token
    FOR UPDATE OF rollup
)
UPDATE homebrew_inventory_package_rollups AS rollup
SET as_of = sqlc.arg(accepted_at)::timestamptz
FROM lagging
WHERE (rollup.kind, rollup.tap_key, rollup.token) = (lagging.kind, lagging.tap_key, lagging.token);

-- name: ListDriftedInventoryPackageRollups :many
-- Read-only drift detection for the scheduled repair. A package is drifted when
-- its two rollup rows differ from the aggregate of the current packages, or
-- when a rollup row exists for a package no device holds, or the reverse.
-- Nothing here takes a row lock.
WITH expected AS (
    SELECT package.kind,
           package.tap_key,
           package.token,
           count(*) AS devices_installed,
           count(*) FILTER (WHERE COALESCE((package.facts->>'outdated')::boolean, false)) AS outdated_devices,
           max(observation.accepted_at) AS as_of,
           CASE WHEN bool_or(
               package.kind = 'cask' OR (package.facts->'installed') @> '[{"installedOnRequest": true}]'::jsonb
           ) THEN 'explicit' ELSE 'transitive' END AS installation
    FROM device_homebrew_inventory_current_packages AS package
    JOIN homebrew_inventory_observations AS observation
      ON (observation.device_id, observation.observation_id) = (package.device_id, package.observation_id)
    GROUP BY package.kind, package.tap_key, package.token
), keys AS (
    SELECT kind, tap_key, token FROM expected
    UNION
    SELECT kind, tap_key, token FROM homebrew_inventory_package_rollups
    UNION
    SELECT kind, tap_key, token FROM homebrew_inventory_package_installation_rollups
)
SELECT keys.kind, keys.tap_key, keys.token
FROM keys
LEFT JOIN expected
  ON (expected.kind, expected.tap_key, expected.token) = (keys.kind, keys.tap_key, keys.token)
LEFT JOIN homebrew_inventory_package_rollups AS rollup
  ON (rollup.kind, rollup.tap_key, rollup.token) = (keys.kind, keys.tap_key, keys.token)
LEFT JOIN homebrew_inventory_package_installation_rollups AS classification
  ON (classification.kind, classification.tap_key, classification.token) = (keys.kind, keys.tap_key, keys.token)
WHERE (expected.devices_installed, expected.outdated_devices, expected.as_of)
          IS DISTINCT FROM (rollup.devices_installed, rollup.outdated_devices, rollup.as_of)
   OR expected.installation IS DISTINCT FROM classification.installation
ORDER BY keys.kind, keys.tap_key, keys.token
LIMIT sqlc.arg(row_limit)::int;

-- name: EnsureInventoryPackageRollupRowsForRepair :exec
-- A package whose rollup row is missing has nothing to lock, so an ingest could
-- recreate and commit it after the recompute took its snapshot and the repair
-- would overwrite it with the older aggregate. The repair therefore creates a
-- placeholder for each missing row first, in key order: against an ingest's
-- uncommitted row the insert waits (or gives up at the lock timeout), against a
-- committed one it does nothing, and a placeholder it created is locked by this
-- transaction. The absolute recompute overwrites every placeholder, or deletes
-- it when no device holds the package.
INSERT INTO homebrew_inventory_package_rollups (
    kind, tap_key, token, devices_installed, outdated_devices, as_of
)
SELECT candidate.kind, candidate.tap_key, candidate.token, 1, 0, 'epoch'::timestamptz
FROM jsonb_to_recordset(sqlc.arg(packages)::jsonb) AS candidate(kind text, tap_key text, token text)
WHERE NOT EXISTS (
    SELECT 1
    FROM homebrew_inventory_package_rollups AS rollup
    WHERE (rollup.kind, rollup.tap_key, rollup.token) = (candidate.kind, candidate.tap_key, candidate.token)
)
ORDER BY candidate.kind, candidate.tap_key, candidate.token
ON CONFLICT (kind, tap_key, token) DO NOTHING;

-- name: EnsureInventoryPackageInstallationRollupRowsForRepair :exec
-- The same placeholder for a missing installation classification row.
INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
SELECT candidate.kind, candidate.tap_key, candidate.token, 'transitive'
FROM jsonb_to_recordset(sqlc.arg(packages)::jsonb) AS candidate(kind text, tap_key text, token text)
WHERE NOT EXISTS (
    SELECT 1
    FROM homebrew_inventory_package_installation_rollups AS classification
    WHERE (classification.kind, classification.tap_key, classification.token) =
          (candidate.kind, candidate.tap_key, candidate.token)
)
ORDER BY candidate.kind, candidate.tap_key, candidate.token
ON CONFLICT (kind, tap_key, token) DO NOTHING;

-- name: LockInventoryPackageRollupsForRepair :many
-- The repair locks the rows it is about to rewrite, in key order, in a
-- statement of its own: the aggregate that follows runs on a fresh snapshot, so
-- it sees everything an ingest committed before it released these rows. Run
-- after the two Ensure statements above, so that every named package has a row.
SELECT rollup.kind, rollup.tap_key, rollup.token
FROM homebrew_inventory_package_rollups AS rollup
JOIN jsonb_to_recordset(sqlc.arg(packages)::jsonb) AS candidate(kind text, tap_key text, token text)
  ON (rollup.kind, rollup.tap_key, rollup.token) = (candidate.kind, candidate.tap_key, candidate.token)
ORDER BY rollup.kind, rollup.tap_key, rollup.token
FOR UPDATE OF rollup;

-- name: LockInventoryPackageInstallationRollupsForRepair :many
SELECT classification.kind, classification.tap_key, classification.token
FROM homebrew_inventory_package_installation_rollups AS classification
JOIN jsonb_to_recordset(sqlc.arg(packages)::jsonb) AS candidate(kind text, tap_key text, token text)
  ON (classification.kind, classification.tap_key, classification.token) = (candidate.kind, candidate.tap_key, candidate.token)
ORDER BY classification.kind, classification.tap_key, classification.token
FOR UPDATE OF classification;

-- name: RepairInventoryPackageRollups :exec
-- Absolute recompute of both rollup rows of each named package from the current
-- packages, with the same aggregate as RebuildInventoryPackageRollups; a
-- package no device holds loses its rollup rows. Run after the two lock
-- statements above, inside the same transaction.
WITH affected AS (
    SELECT element.value->>'kind' AS kind, element.value->>'tap_key' AS tap_key, element.value->>'token' AS token
    FROM jsonb_array_elements(sqlc.arg(packages)::jsonb) AS element
), counts AS (
    INSERT INTO homebrew_inventory_package_rollups (
        kind, tap_key, token, devices_installed, outdated_devices, as_of
    )
    SELECT package.kind,
           package.tap_key,
           package.token,
           count(*),
           count(*) FILTER (WHERE COALESCE((package.facts->>'outdated')::boolean, false)),
           max(observation.accepted_at)
    FROM affected
    JOIN device_homebrew_inventory_current_packages AS package
      ON (package.kind, package.tap_key, package.token) = (affected.kind, affected.tap_key, affected.token)
    JOIN homebrew_inventory_observations AS observation
      ON (observation.device_id, observation.observation_id) = (package.device_id, package.observation_id)
    GROUP BY package.kind, package.tap_key, package.token
    ORDER BY package.kind, package.tap_key, package.token
    ON CONFLICT (kind, tap_key, token) DO UPDATE
    SET devices_installed = EXCLUDED.devices_installed,
        outdated_devices = EXCLUDED.outdated_devices,
        as_of = EXCLUDED.as_of
    WHERE (homebrew_inventory_package_rollups.devices_installed,
           homebrew_inventory_package_rollups.outdated_devices,
           homebrew_inventory_package_rollups.as_of)
          IS DISTINCT FROM (EXCLUDED.devices_installed, EXCLUDED.outdated_devices, EXCLUDED.as_of)
), classifications AS (
    INSERT INTO homebrew_inventory_package_installation_rollups (kind, tap_key, token, installation)
    SELECT package.kind,
           package.tap_key,
           package.token,
           CASE WHEN bool_or(
               package.kind = 'cask' OR EXISTS (
                   SELECT 1
                   FROM jsonb_array_elements(package.facts->'installed') AS installed(version)
                   WHERE (installed.version->>'installedOnRequest')::boolean
               )
           ) THEN 'explicit' ELSE 'transitive' END
    FROM affected
    JOIN device_homebrew_inventory_current_packages AS package
      ON (package.kind, package.tap_key, package.token) = (affected.kind, affected.tap_key, affected.token)
    GROUP BY package.kind, package.tap_key, package.token
    ORDER BY package.kind, package.tap_key, package.token
    ON CONFLICT (kind, tap_key, token) DO UPDATE
    SET installation = EXCLUDED.installation
    WHERE homebrew_inventory_package_installation_rollups.installation IS DISTINCT FROM EXCLUDED.installation
), gone AS (
    SELECT affected.kind, affected.tap_key, affected.token
    FROM affected
    WHERE NOT EXISTS (
        SELECT 1
        FROM device_homebrew_inventory_current_packages AS package
        WHERE (package.kind, package.tap_key, package.token) =
              (affected.kind, affected.tap_key, affected.token)
    )
), stale_classifications AS (
    DELETE FROM homebrew_inventory_package_installation_rollups AS classification
    USING gone
    WHERE (classification.kind, classification.tap_key, classification.token) =
          (gone.kind, gone.tap_key, gone.token)
)
DELETE FROM homebrew_inventory_package_rollups AS rollup
USING gone
WHERE (rollup.kind, rollup.tap_key, rollup.token) = (gone.kind, gone.tap_key, gone.token);
