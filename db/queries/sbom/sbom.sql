-- name: SBOMSourceAt :one
SELECT clock_timestamp() AS source_at;

-- name: GetSBOMAuthority :one
SELECT authority_id, source_id, created_at
FROM sbom_attestation_authorities
WHERE singleton;

-- name: LockSBOMAuthority :one
SELECT authority_id, source_id, created_at
FROM sbom_attestation_authorities
WHERE singleton
FOR UPDATE;

-- name: InsertSBOMAuthority :exec
INSERT INTO sbom_attestation_authorities (singleton, authority_id, source_id, created_at)
VALUES (true, sqlc.arg(authority_id), sqlc.arg(source_id), sqlc.arg(created_at));

-- name: InsertSBOMEpoch :exec
INSERT INTO sbom_attestation_epochs (
    authority_id, epoch, state, activated_at, retired_at, public_key,
    key_fingerprint, wrapping_key_reference, nonce, ciphertext, tag
) VALUES (
    sqlc.arg(authority_id), sqlc.arg(epoch), sqlc.arg(state), sqlc.arg(activated_at),
    sqlc.narg(retired_at), sqlc.arg(public_key), sqlc.arg(key_fingerprint),
    sqlc.arg(wrapping_key_reference), sqlc.arg(nonce), sqlc.arg(ciphertext), sqlc.arg(tag)
);

-- name: LockActiveSBOMEpoch :one
SELECT authority_id, epoch, activated_at, public_key, key_fingerprint,
       wrapping_key_reference, nonce, ciphertext, tag
FROM sbom_attestation_epochs
WHERE authority_id = sqlc.arg(authority_id) AND state = 'active'
FOR UPDATE;

-- name: RetireActiveSBOMEpoch :one
UPDATE sbom_attestation_epochs
SET state = 'retired', retired_at = sqlc.arg(retired_at)
WHERE authority_id = sqlc.arg(authority_id)
  AND epoch = sqlc.arg(epoch)
  AND state = 'active'
RETURNING epoch;

-- name: LockSBOMEpochsForRewrap :many
SELECT authority_id, epoch, state, activated_at, retired_at, public_key,
       key_fingerprint, wrapping_key_reference, nonce, ciphertext, tag
FROM sbom_attestation_epochs
WHERE authority_id = sqlc.arg(authority_id)
ORDER BY epoch ASC
FOR UPDATE;

-- name: RewrapSBOMEpoch :one
UPDATE sbom_attestation_epochs
SET wrapping_key_reference = sqlc.arg(wrapping_key_reference),
    nonce = sqlc.arg(nonce),
    ciphertext = sqlc.arg(ciphertext),
    tag = sqlc.arg(tag)
WHERE authority_id = sqlc.arg(authority_id)
  AND epoch = sqlc.arg(epoch)
  AND wrapping_key_reference = sqlc.arg(previous_wrapping_key_reference)
RETURNING epoch;

-- name: ListSBOMEpochsThrough :many
SELECT epoch, state, activated_at, retired_at, public_key, key_fingerprint
FROM sbom_attestation_epochs
WHERE authority_id = sqlc.arg(authority_id)
  AND epoch <= sqlc.arg(signing_epoch)
ORDER BY epoch ASC;

-- name: SBOMGeneratedAt :one
SELECT clock_timestamp() AS generated_at;

-- The left joins preserve active endpoints with no accepted head so fleet
-- exports disclose them rather than inventing an empty inventory.
-- name: ListSBOMInventorySelections :many
SELECT endpoint.id AS device_id,
       head.observation_id AS inventory_head_observation_id,
       head.history_observation_id AS inventory_content_observation_id,
       source_observation.collected_at AS source_collection_time,
       content_observation.collected_at AS content_collection_time,
       content_observation.evidence_digest,
       content_observation.content_hash AS evidence_content_hash
FROM managed_endpoints AS endpoint
LEFT JOIN device_homebrew_inventory_heads AS head ON head.device_id = endpoint.id
LEFT JOIN homebrew_inventory_observations AS source_observation
  ON (source_observation.device_id, source_observation.observation_id) = (head.device_id, head.observation_id)
LEFT JOIN homebrew_inventory_observations AS content_observation
  ON (content_observation.device_id, content_observation.observation_id) = (head.device_id, head.history_observation_id)
WHERE endpoint.status = 'active'
  AND (sqlc.narg(device_id)::uuid IS NULL OR endpoint.id = sqlc.narg(device_id)::uuid)
ORDER BY endpoint.id ASC;

-- The current projection is joined specifically to history_observation_id.
-- Formulae yield one row per installed-version evidence element. Casks yield
-- their one installedVersion with subindex zero. The service fails closed on
-- malformed facts rather than treating a missing row as an empty package.
-- name: ListSBOMCurrentPackages :many
SELECT package.device_id,
       head.observation_id AS inventory_head_observation_id,
       head.history_observation_id AS inventory_content_observation_id,
       source_observation.collected_at AS source_collection_time,
       content_observation.collected_at AS content_collection_time,
       content_observation.evidence_digest,
       content_observation.content_hash AS evidence_content_hash,
       package.kind, package.tap_key, package.token, package.license,
       installed.version AS installed_version,
       COALESCE(installed.subindex, 0)::bigint AS installed_version_subindex,
       package.facts
FROM device_homebrew_inventory_current_packages AS package
JOIN device_homebrew_inventory_heads AS head ON head.device_id = package.device_id
JOIN homebrew_inventory_observations AS source_observation
  ON (source_observation.device_id, source_observation.observation_id) = (head.device_id, head.observation_id)
JOIN homebrew_inventory_observations AS content_observation
  ON (content_observation.device_id, content_observation.observation_id) = (head.device_id, head.history_observation_id)
LEFT JOIN LATERAL (
    SELECT formula.version->>'version' AS version, (formula.ordinality - 1)::bigint AS subindex
    FROM jsonb_array_elements(COALESCE(package.facts->'installed', '[]'::jsonb)) WITH ORDINALITY AS formula(version, ordinality)
    WHERE package.kind = 'formula'
    UNION ALL
    SELECT package.facts->>'installedVersion', 0::bigint
    WHERE package.kind = 'cask'
) AS installed ON true
WHERE package.device_id = ANY(sqlc.arg(device_ids)::uuid[])
  AND package.observation_id = head.history_observation_id
ORDER BY package.device_id ASC, package.kind ASC, package.tap_key ASC, package.token ASC,
         COALESCE(installed.version, '') ASC, installed.subindex ASC
LIMIT sqlc.arg(component_limit);

-- name: InsertSBOMArtifact :exec
INSERT INTO sbom_attestation_artifacts (
    id, requested_by_user_id, format, scope_type, scope_device_id, source_at,
    generated_at, authority_id, signing_epoch, key_fingerprint, maximum_components,
    component_count, truncated, document_length, document_sha256,
    verifier_metadata_sha256, bundle_sha256, bundle, created_at, expires_at
) VALUES (
    sqlc.arg(id), sqlc.arg(requested_by_user_id), sqlc.arg(format), sqlc.arg(scope_type),
    sqlc.narg(scope_device_id), sqlc.arg(source_at), sqlc.arg(generated_at),
    sqlc.arg(authority_id), sqlc.arg(signing_epoch), sqlc.arg(key_fingerprint),
    sqlc.arg(maximum_components), sqlc.arg(component_count), sqlc.arg(truncated),
    sqlc.arg(document_length), sqlc.arg(document_sha256), sqlc.arg(verifier_metadata_sha256),
    sqlc.arg(bundle_sha256), sqlc.arg(bundle), sqlc.arg(created_at), sqlc.arg(expires_at)
);

-- name: InsertSBOMArtifactInventorySelection :exec
INSERT INTO sbom_attestation_artifact_inventory_selections (
    artifact_id, device_id, inventory_head_observation_id, inventory_content_observation_id,
    source_collection_time, content_collection_time, evidence_digest,
    evidence_content_hash, evidence_content_hash_algorithm
) VALUES (
    sqlc.arg(artifact_id), sqlc.arg(device_id), sqlc.arg(inventory_head_observation_id),
    sqlc.arg(inventory_content_observation_id), sqlc.arg(source_collection_time),
    sqlc.arg(content_collection_time), sqlc.arg(evidence_digest), sqlc.arg(evidence_content_hash),
    sqlc.narg(evidence_content_hash_algorithm)
);

-- name: InsertSBOMExportBulkRead :exec
INSERT INTO sbom_attestation_export_bulk_reads (
    id, artifact_id, actor_user_id, capability, format, applied_scope, signing_epoch,
    key_fingerprint, maximum_components, component_count, truncated,
    document_sha256, verifier_metadata_sha256, bundle_sha256, inventory_selections, occurred_at
) VALUES (
    sqlc.arg(id), sqlc.arg(artifact_id), sqlc.arg(actor_user_id), 'sbom.export', sqlc.arg(format),
    sqlc.arg(applied_scope), sqlc.arg(signing_epoch), sqlc.arg(key_fingerprint),
    sqlc.arg(maximum_components), sqlc.arg(component_count), sqlc.arg(truncated),
    sqlc.arg(document_sha256), sqlc.arg(verifier_metadata_sha256), sqlc.arg(bundle_sha256),
    sqlc.arg(inventory_selections), sqlc.arg(occurred_at)
);

-- name: InsertSBOMUnsupportedEvidenceAudit :exec
INSERT INTO sbom_unsupported_evidence_audits (
    id, event_type, requester_user_id, format, applied_scope, reason_code,
    affected_component_count, occurred_at
) VALUES (
    sqlc.arg(id), 'sbom.export.unsupported_evidence', sqlc.arg(requester_user_id), sqlc.arg(format), sqlc.arg(applied_scope),
    'required-evidence-unavailable', sqlc.arg(affected_component_count), sqlc.arg(occurred_at)
);

-- name: InsertSBOMAccessBulkRead :exec
INSERT INTO sbom_attestation_access_bulk_reads (
    id, operation, actor_user_id, capability, artifact_id,
    applied_scope, content_sha256, occurred_at
) VALUES (
    sqlc.arg(id), sqlc.arg(operation), sqlc.arg(actor_user_id), sqlc.arg(capability),
    sqlc.narg(artifact_id), sqlc.arg(applied_scope), sqlc.arg(content_sha256), sqlc.arg(occurred_at)
);

-- name: OpenSBOMArtifact :one
SELECT artifact.id, artifact.format, artifact.bundle, artifact.bundle_sha256,
       artifact.expires_at
FROM sbom_attestation_artifacts AS artifact
WHERE artifact.id = sqlc.arg(artifact_id)
  AND artifact.requested_by_user_id = sqlc.arg(requested_by_user_id)
  AND artifact.expires_at > sqlc.arg(now);

-- name: DescribeSBOMArtifact :one
SELECT artifact.id, artifact.requested_by_user_id, artifact.format, artifact.scope_type,
       artifact.scope_device_id, artifact.source_at, artifact.generated_at, artifact.authority_id,
       artifact.signing_epoch, artifact.key_fingerprint, artifact.maximum_components,
       artifact.component_count, artifact.truncated, artifact.document_length,
       artifact.document_sha256, artifact.verifier_metadata_sha256, artifact.bundle_sha256,
       artifact.created_at, artifact.expires_at
FROM sbom_attestation_artifacts AS artifact
WHERE artifact.id = sqlc.arg(artifact_id)
  AND artifact.requested_by_user_id = sqlc.arg(requested_by_user_id);

-- name: ListSBOMArtifactInventorySelections :many
SELECT device_id, inventory_head_observation_id, inventory_content_observation_id,
       source_collection_time, content_collection_time, evidence_digest,
       evidence_content_hash, evidence_content_hash_algorithm
FROM sbom_attestation_artifact_inventory_selections
WHERE artifact_id = sqlc.arg(artifact_id)
ORDER BY device_id ASC;

-- name: DescribeSBOMVerifierMetadata :many
SELECT authority.authority_id, epoch.epoch, epoch.state,
       epoch.activated_at, epoch.retired_at, epoch.public_key, epoch.key_fingerprint
FROM sbom_attestation_authorities AS authority
JOIN sbom_attestation_epochs AS epoch ON epoch.authority_id = authority.authority_id
WHERE authority.singleton
ORDER BY epoch.epoch ASC;
