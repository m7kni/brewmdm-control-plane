-- name: InsertCatalogueAvailabilityBaselineSnapshot :exec
INSERT INTO catalogue_availability_baseline_snapshots (
    id, generator_format, generated_at, source_as_of, payload_digest,
    freshness_state, complete, activated_at
) VALUES (
    sqlc.arg(id), sqlc.arg(generator_format), sqlc.arg(generated_at), sqlc.arg(source_as_of),
    sqlc.arg(payload_digest), sqlc.arg(freshness_state), sqlc.arg(complete), sqlc.narg(activated_at)
);

-- name: InsertCatalogueAvailabilityBaselineRow :exec
INSERT INTO catalogue_availability_baseline_rows (
    snapshot_id, package_kind, package_identity, platform, architecture,
    status, bottle_tag
) VALUES (
    sqlc.arg(snapshot_id), sqlc.arg(package_kind), sqlc.arg(package_identity),
    sqlc.arg(platform), sqlc.arg(architecture), sqlc.arg(status), sqlc.narg(bottle_tag)
);

-- name: InsertCatalogueAvailabilityBaselineRows :exec
INSERT INTO catalogue_availability_baseline_rows (
    snapshot_id, package_kind, package_identity, platform, architecture,
    status, bottle_tag
)
SELECT sqlc.arg(snapshot_id), row.package_kind, row.package_identity,
       row.platform, row.architecture, row.status, row.bottle_tag
FROM jsonb_to_recordset(sqlc.arg(rows)::jsonb) AS row(
    package_kind text, package_identity text, platform text,
    architecture text, status text, bottle_tag text
);

-- name: ActivateCatalogueAvailabilityBaseline :exec
INSERT INTO catalogue_availability_baseline_state (singleton, current_snapshot_id, activated_at)
VALUES (true, sqlc.arg(snapshot_id), sqlc.arg(activated_at))
ON CONFLICT (singleton) DO UPDATE
SET current_snapshot_id = EXCLUDED.current_snapshot_id,
    activated_at = EXCLUDED.activated_at;

-- name: GetCurrentCatalogueAvailabilityBaseline :one
SELECT baseline.id, baseline.generator_format, baseline.generated_at,
       baseline.source_as_of, baseline.payload_digest, baseline.freshness_state,
       baseline.complete, baseline.activated_at
FROM catalogue_availability_baseline_state AS state
JOIN catalogue_availability_baseline_snapshots AS baseline
  ON baseline.id = state.current_snapshot_id
WHERE state.singleton;

-- name: GetCatalogueAvailabilityBaselineSnapshot :one
SELECT id, generator_format, generated_at, source_as_of, payload_digest, freshness_state,
       complete, activated_at
FROM catalogue_availability_baseline_snapshots
WHERE id = sqlc.arg(id);

-- name: HasCatalogueAvailabilityBaselineRows :one
SELECT EXISTS (
    SELECT 1 FROM catalogue_availability_baseline_rows
    WHERE snapshot_id = sqlc.arg(snapshot_id)
);

-- name: GetCatalogueAvailabilityBaselineRow :one
SELECT snapshot_id, package_kind, package_identity, platform, architecture,
       status, bottle_tag, source
FROM catalogue_availability_baseline_rows
WHERE snapshot_id = sqlc.arg(snapshot_id)
  AND package_kind = sqlc.arg(package_kind)
  AND package_identity = sqlc.arg(package_identity)
  AND platform = sqlc.arg(platform)
  AND architecture = sqlc.arg(architecture);

-- name: GetCurrentCatalogueAvailabilityBaselineRow :one
SELECT row.snapshot_id, row.package_kind, row.package_identity, row.platform,
       row.architecture, row.status, row.bottle_tag, row.source
FROM catalogue_availability_baseline_state AS state
JOIN catalogue_availability_baseline_rows AS row
  ON row.snapshot_id = state.current_snapshot_id
WHERE state.singleton
  AND row.package_kind = sqlc.arg(package_kind)
  AND row.package_identity = sqlc.arg(package_identity)
  AND row.platform = sqlc.arg(platform)
  AND row.architecture = sqlc.arg(architecture);

-- name: ListCurrentCatalogueAvailabilityBaselineRows :many
-- One read for every cell of an endpoint upload. cells is a jsonb array of
-- objects carrying package_kind, package_identity, platform and architecture;
-- a cell with no baseline row is simply absent from the result.
SELECT row.snapshot_id, row.package_kind, row.package_identity, row.platform,
       row.architecture, row.status, row.bottle_tag, row.source
FROM catalogue_availability_baseline_state AS state
JOIN catalogue_availability_baseline_rows AS row
  ON row.snapshot_id = state.current_snapshot_id
JOIN jsonb_to_recordset(sqlc.arg(cells)::jsonb) AS cell(
    package_kind text, package_identity text, platform text, architecture text
)
  ON (row.package_kind, row.package_identity, row.platform, row.architecture) =
     (cell.package_kind, cell.package_identity, cell.platform, cell.architecture)
WHERE state.singleton
ORDER BY row.package_kind, row.package_identity, row.platform, row.architecture;

-- name: ListCurrentEndpointAvailabilityRows :many
SELECT row.device_id, row.observation_id, row.package_kind, row.package_identity,
       row.platform, row.architecture, row.status, row.bottle_tag,
       row.collected_at, row.accepted_at, row.source
FROM catalogue_availability_endpoint_rows AS row
JOIN device_homebrew_inventory_heads AS head
  ON head.device_id = row.device_id AND head.observation_id = row.observation_id
ORDER BY row.device_id, row.package_kind, row.package_identity, row.platform, row.architecture;

-- name: GetCurrentCatalogueAvailabilityEndpointRow :one
SELECT row.device_id, row.observation_id, row.package_kind, row.package_identity,
       row.platform, row.architecture, row.status, row.bottle_tag,
       row.collected_at, row.accepted_at, row.source
FROM catalogue_availability_endpoint_rows AS row
JOIN device_homebrew_inventory_heads AS head
  ON head.device_id = row.device_id AND head.observation_id = row.observation_id
WHERE row.device_id = sqlc.arg(device_id)
  AND row.package_kind = sqlc.arg(package_kind)
  AND row.package_identity = sqlc.arg(package_identity);

-- name: ReconcileCatalogueAvailabilityBaseline :exec
-- Compares every device's current rows with a newly activated snapshot in one
-- statement, however many devices there are. A cell that differs gets a new
-- event, which supersedes its previous one. Every other current disagreement
-- ends, because the pair agrees now or one side of it is gone. unspecified_tag
-- marks a bottle of the embedded list, which no endpoint can dispute.
WITH differing AS (
    INSERT INTO catalogue_availability_disagreement_events (
        id, device_id, package_kind, package_identity, platform, architecture,
        endpoint_observation_id, baseline_snapshot_id, endpoint_status,
        endpoint_bottle_tag, baseline_status, baseline_bottle_tag, detected_at
    )
    SELECT gen_random_uuid(), row.device_id, row.package_kind, row.package_identity,
           row.platform, row.architecture, row.observation_id, baseline.snapshot_id,
           row.status, row.bottle_tag, baseline.status, baseline.bottle_tag, sqlc.arg(detected_at)
    FROM catalogue_availability_endpoint_rows AS row
    JOIN device_homebrew_inventory_heads AS head
      ON head.device_id = row.device_id AND head.observation_id = row.observation_id
    JOIN catalogue_availability_baseline_rows AS baseline
      ON baseline.snapshot_id = sqlc.arg(snapshot_id)
     AND baseline.package_kind = row.package_kind
     AND baseline.package_identity = row.package_identity
     AND baseline.platform = row.platform
     AND baseline.architecture = row.architecture
    WHERE baseline.bottle_tag IS DISTINCT FROM sqlc.arg(unspecified_tag)::text
      AND (row.status <> baseline.status OR row.bottle_tag IS DISTINCT FROM baseline.bottle_tag)
    RETURNING id, device_id, package_kind, package_identity, platform, architecture
), superseded AS (
    UPDATE catalogue_availability_disagreement_events AS event
    SET superseded_by_disagreement_event_id = differing.id,
        superseded_by_baseline_snapshot_id = CASE WHEN differing.id IS NULL THEN sqlc.arg(snapshot_id)::uuid END
    FROM catalogue_availability_current_disagreements AS current
    LEFT JOIN differing USING (device_id, package_kind, package_identity, platform, architecture)
    WHERE event.id = current.event_id
      AND event.superseded_by_disagreement_event_id IS NULL
      AND event.superseded_by_inventory_observation_id IS NULL
      AND event.superseded_by_baseline_snapshot_id IS NULL
), ended AS (
    DELETE FROM catalogue_availability_current_disagreements AS current
    WHERE NOT EXISTS (
        SELECT 1 FROM differing
        WHERE (differing.device_id, differing.package_kind, differing.package_identity, differing.platform, differing.architecture) =
              (current.device_id, current.package_kind, current.package_identity, current.platform, current.architecture)
    )
)
INSERT INTO catalogue_availability_current_disagreements (
    device_id, package_kind, package_identity, platform, architecture, event_id
)
SELECT device_id, package_kind, package_identity, platform, architecture, id
FROM differing
ON CONFLICT (device_id, package_kind, package_identity, platform, architecture) DO UPDATE
SET event_id = EXCLUDED.event_id;

-- name: InsertCatalogueAvailabilityDisagreementEvent :exec
INSERT INTO catalogue_availability_disagreement_events (
    id, device_id, package_kind, package_identity, platform, architecture,
    endpoint_observation_id, baseline_snapshot_id, endpoint_status,
    endpoint_bottle_tag, baseline_status, baseline_bottle_tag, detected_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(package_kind), sqlc.arg(package_identity),
    sqlc.arg(platform), sqlc.arg(architecture), sqlc.arg(endpoint_observation_id),
    sqlc.arg(baseline_snapshot_id), sqlc.arg(endpoint_status), sqlc.narg(endpoint_bottle_tag),
    sqlc.arg(baseline_status), sqlc.narg(baseline_bottle_tag), sqlc.arg(detected_at)
);

-- name: GetCurrentCatalogueAvailabilityDisagreement :one
SELECT current.device_id, current.package_kind, current.package_identity,
       current.platform, current.architecture, current.event_id
FROM catalogue_availability_current_disagreements AS current
WHERE current.device_id = sqlc.arg(device_id)
  AND current.package_kind = sqlc.arg(package_kind)
  AND current.package_identity = sqlc.arg(package_identity)
  AND current.platform = sqlc.arg(platform)
  AND current.architecture = sqlc.arg(architecture);

-- name: UpsertCurrentCatalogueAvailabilityDisagreement :exec
INSERT INTO catalogue_availability_current_disagreements (
    device_id, package_kind, package_identity, platform, architecture, event_id
) VALUES (
    sqlc.arg(device_id), sqlc.arg(package_kind), sqlc.arg(package_identity),
    sqlc.arg(platform), sqlc.arg(architecture), sqlc.arg(event_id)
)
ON CONFLICT (device_id, package_kind, package_identity, platform, architecture) DO UPDATE
SET event_id = EXCLUDED.event_id;

-- name: SupersedeCatalogueAvailabilityDisagreement :exec
UPDATE catalogue_availability_disagreement_events
SET superseded_by_disagreement_event_id = sqlc.narg(superseded_by_disagreement_event_id),
    superseded_by_inventory_observation_id = sqlc.narg(superseded_by_inventory_observation_id),
    superseded_by_baseline_snapshot_id = sqlc.narg(superseded_by_baseline_snapshot_id)
WHERE id = sqlc.arg(id)
  AND superseded_by_disagreement_event_id IS NULL
  AND superseded_by_inventory_observation_id IS NULL
  AND superseded_by_baseline_snapshot_id IS NULL;

-- name: DeleteCurrentCatalogueAvailabilityDisagreement :exec
DELETE FROM catalogue_availability_current_disagreements
WHERE device_id = sqlc.arg(device_id)
  AND package_kind = sqlc.arg(package_kind)
  AND package_identity = sqlc.arg(package_identity)
  AND platform = sqlc.arg(platform)
  AND architecture = sqlc.arg(architecture);

-- name: ListCurrentCatalogueAvailabilityDisagreements :many
SELECT current.device_id, current.package_kind, current.package_identity,
       current.platform, current.architecture, current.event_id,
       event.endpoint_observation_id, event.baseline_snapshot_id,
       event.endpoint_status, event.endpoint_bottle_tag, event.baseline_status,
       event.baseline_bottle_tag, event.detected_at
FROM catalogue_availability_current_disagreements AS current
JOIN catalogue_availability_disagreement_events AS event
  ON event.id = current.event_id
ORDER BY event.detected_at DESC, current.device_id, current.package_kind,
         current.package_identity
 LIMIT sqlc.arg(page_limit);

-- name: ListCurrentCatalogueAvailabilityDisagreementsForDevice :many
SELECT current.device_id, current.package_kind, current.package_identity,
       current.platform, current.architecture, current.event_id,
       event.endpoint_observation_id, event.baseline_snapshot_id,
       event.endpoint_status, event.endpoint_bottle_tag, event.baseline_status,
       event.baseline_bottle_tag, event.detected_at
FROM catalogue_availability_current_disagreements AS current
JOIN catalogue_availability_disagreement_events AS event
  ON event.id = current.event_id
WHERE current.device_id = sqlc.arg(device_id)
ORDER BY event.detected_at DESC, current.package_kind, current.package_identity;
