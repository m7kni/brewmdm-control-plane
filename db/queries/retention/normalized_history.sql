-- name: DeleteExpiredInventoryPackageChanges :one
WITH candidates AS MATERIALIZED (
    SELECT changes.device_id, changes.after_observation_id, changes.kind, changes.tap_key, changes.token
    FROM device_homebrew_inventory_package_changes AS changes
    JOIN homebrew_inventory_observations AS observation
      ON (observation.device_id, observation.observation_id) = (changes.device_id, changes.after_observation_id)
    WHERE observation.accepted_at < sqlc.arg(cutoff_at)
    ORDER BY observation.accepted_at, changes.device_id, changes.after_observation_id, changes.kind, changes.tap_key, changes.token
    LIMIT sqlc.arg(batch_size)
), marked AS (
    UPDATE homebrew_inventory_observations AS observation
    SET package_changes_complete = false
    WHERE (observation.device_id, observation.observation_id) IN (
        SELECT candidates.device_id, candidates.after_observation_id FROM candidates
    )
    RETURNING observation.device_id, observation.observation_id
), deleted AS (
    DELETE FROM device_homebrew_inventory_package_changes AS changes
    USING candidates, marked
    WHERE (changes.device_id, changes.after_observation_id, changes.kind, changes.tap_key, changes.token) = (candidates.device_id, candidates.after_observation_id, candidates.kind, candidates.tap_key, candidates.token)
      AND (marked.device_id, marked.observation_id) = (candidates.device_id, candidates.after_observation_id)
    RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- name: DeleteExpiredSBOMArtifacts :one
WITH candidates AS MATERIALIZED (
    SELECT id
    FROM sbom_attestation_artifacts
    WHERE expires_at <= statement_timestamp()
    ORDER BY expires_at, id
    LIMIT sqlc.arg(batch_size)
), deleted AS (
    DELETE FROM sbom_attestation_artifacts AS artifact
    USING candidates WHERE artifact.id = candidates.id RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;

-- name: DeleteUnreferencedExpiredInventoryObservations :one
WITH candidates AS MATERIALIZED (
    SELECT observation.device_id, observation.observation_id
    FROM homebrew_inventory_observations AS observation
    WHERE observation.accepted_at < sqlc.arg(cutoff_at)
      AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_heads AS head WHERE (head.device_id, head.observation_id) = (observation.device_id, observation.observation_id))
      AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_heads AS head WHERE (head.device_id, head.history_observation_id) = (observation.device_id, observation.observation_id))
      AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages AS current_state WHERE (current_state.device_id, current_state.observation_id) = (observation.device_id, observation.observation_id))
      AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_package_changes AS changes WHERE (changes.device_id, changes.after_observation_id) = (observation.device_id, observation.observation_id) OR (changes.device_id, changes.before_observation_id) = (observation.device_id, observation.observation_id))
      AND NOT EXISTS (
          SELECT 1 FROM sbom_attestation_artifact_inventory_selections AS selection
          WHERE (selection.device_id, selection.inventory_head_observation_id) = (observation.device_id, observation.observation_id)
      )
      AND NOT EXISTS (
          SELECT 1 FROM sbom_attestation_artifact_inventory_selections AS selection
          WHERE (selection.device_id, selection.inventory_content_observation_id) = (observation.device_id, observation.observation_id)
      )
      AND NOT EXISTS (SELECT 1 FROM catalogue_availability_endpoint_rows AS availability WHERE (availability.device_id, availability.observation_id) = (observation.device_id, observation.observation_id))
      AND NOT EXISTS (
          SELECT 1 FROM catalogue_availability_disagreement_events AS disagreement
          WHERE (disagreement.device_id, disagreement.endpoint_observation_id) = (observation.device_id, observation.observation_id)
             OR (disagreement.device_id, disagreement.superseded_by_inventory_observation_id) = (observation.device_id, observation.observation_id)
      )
    ORDER BY observation.accepted_at, observation.device_id, observation.observation_id
    LIMIT sqlc.arg(batch_size)
), deleted AS (
    DELETE FROM homebrew_inventory_observations AS observation
    USING candidates WHERE (observation.device_id, observation.observation_id) = (candidates.device_id, candidates.observation_id) RETURNING 1
)
SELECT count(*)::bigint AS deleted_count FROM deleted;
