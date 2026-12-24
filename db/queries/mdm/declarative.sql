-- name: UpsertMDMStatusSubscriptionDeclaration :one
WITH inserted AS (
    INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier, origin)
    VALUES (sqlc.arg(id), sqlc.arg(declaration_class), sqlc.arg(declaration_type), sqlc.arg(identifier), 'status_subscription')
    ON CONFLICT (identifier) DO NOTHING RETURNING id, current_revision_id
)
SELECT id, current_revision_id FROM inserted
UNION ALL
SELECT id, current_revision_id FROM mdm_declarations WHERE identifier = sqlc.arg(identifier) AND origin = 'status_subscription'
LIMIT 1;

-- name: WithdrawMDMStatusSubscriptionAssignments :exec
DELETE FROM mdm_declaration_assignments AS assignment
USING mdm_declarations AS declaration
WHERE assignment.declaration_id = declaration.id
AND assignment.enrolment_id = sqlc.arg(enrolment_id)
AND declaration.origin = 'status_subscription';

-- name: ListMDMStatusSubscriptionEnrolments :many
SELECT enrolment.id FROM mdm_enrolments enrolment
JOIN mdm_enrolment_declarative_state state ON state.enrolment_id = enrolment.id
WHERE enrolment.enabled AND NOT enrolment.checked_out
AND enrolment.id > sqlc.arg(after_id)::uuid
ORDER BY enrolment.id LIMIT sqlc.arg(page_size)::int;

-- name: GetMDMAutomaticDeclarativeSync :one
SELECT device.authentication_generation, sync.queue_id,
       COALESCE(sync.declarations_token, '')::text AS declarations_token,
       COALESCE(sync.observed, false)::boolean AS observed,
       CASE WHEN command.id IS NOT NULL THEN queue.state ELSE '' END::text AS queue_state,
       COALESCE(command.expires_at > clock_timestamp(), false)::boolean AS unexpired
FROM mdm_enrolments enrolment
JOIN mdm_devices device USING (device_channel_id)
LEFT JOIN mdm_automatic_declarative_syncs sync ON sync.enrolment_id=enrolment.id
 AND sync.authentication_generation=device.authentication_generation
LEFT JOIN mdm_enrolment_queue queue ON queue.id=sync.queue_id AND queue.enrolment_id=enrolment.id
 AND NOT EXISTS (SELECT 1 FROM mdm_profile_command_ownership profile WHERE profile.queue_id=queue.id)
LEFT JOIN mdm_commands command ON command.id=queue.command_id AND command.request_type='DeclarativeManagement'
WHERE enrolment.id=sqlc.arg(enrolment_id) AND enrolment.enabled AND NOT enrolment.checked_out;

-- name: FindMDMAutomaticDeclarativeSyncCoverage :one
SELECT queue.id FROM mdm_enrolment_queue queue
WHERE queue.enrolment_id=sqlc.arg(enrolment_id) AND queue.state IN ('queued','in_flight')
 -- Start from live queue positions. Attribution is one PK probe per candidate,
 -- not a search through retained coverage or operator receipts.
 AND (
     SELECT coverage.is_automatic OR queue.id=sqlc.narg(tracked_queue_id)::uuid
         OR (NOT sqlc.arg(automatic_only)::boolean AND queue.state='queued' AND queue.attempts=0 AND queue.sent_at IS NULL)
     FROM mdm_automatic_declarative_sync_coverage coverage
     JOIN mdm_commands command ON command.id=queue.command_id AND command.request_type='DeclarativeManagement'
     WHERE coverage.queue_id=queue.id AND coverage.enrolment_id=queue.enrolment_id
       AND coverage.authentication_generation=sqlc.arg(authentication_generation)
       AND coverage.declarations_token=sqlc.arg(declarations_token)
       AND command.expires_at>clock_timestamp()
       AND NOT EXISTS (SELECT 1 FROM mdm_profile_command_ownership profile WHERE profile.queue_id=queue.id)
 )
ORDER BY queue.queue_position LIMIT 1 FOR UPDATE OF queue;

-- name: RecordMDMAutomaticDeclarativeSyncCoverage :exec
INSERT INTO mdm_automatic_declarative_sync_coverage (queue_id, enrolment_id, authentication_generation, declarations_token, is_automatic, first_enable)
VALUES (sqlc.arg(queue_id), sqlc.arg(enrolment_id), sqlc.arg(authentication_generation), sqlc.arg(declarations_token), sqlc.arg(is_automatic)::boolean, sqlc.arg(first_enable)::boolean);

-- name: RecordMDMAutomaticDeclarativeSync :exec
INSERT INTO mdm_automatic_declarative_syncs (enrolment_id, authentication_generation, queue_id, declarations_token)
VALUES (sqlc.arg(enrolment_id), sqlc.arg(authentication_generation), sqlc.arg(queue_id), sqlc.arg(declarations_token))
ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,
 queue_id=EXCLUDED.queue_id, declarations_token=EXCLUDED.declarations_token, observed=false;

-- name: ObserveMDMAutomaticDeclarativeSync :exec
UPDATE mdm_automatic_declarative_syncs sync SET observed=true
FROM mdm_enrolments enrolment JOIN mdm_devices device USING (device_channel_id)
WHERE enrolment.id=sqlc.arg(enrolment_id) AND sync.enrolment_id=enrolment.id
 AND sync.authentication_generation=device.authentication_generation AND NOT sync.observed;

-- Queue payloads are immutable. Only a never-attempted, system-owned effect
-- can be removed from the executable queue when a write needs a different token.
-- name: RemoveUnsentMDMAutomaticDeclarativeSync :exec
DELETE FROM mdm_enrolment_queue queue USING mdm_automatic_declarative_syncs sync, mdm_commands command
WHERE sync.enrolment_id=sqlc.arg(enrolment_id) AND sync.authentication_generation=sqlc.arg(authentication_generation)
 AND queue.id=sync.queue_id AND queue.enrolment_id=sync.enrolment_id AND command.id=queue.command_id
 AND command.request_type='DeclarativeManagement' AND queue.state='queued' AND queue.attempts=0 AND queue.sent_at IS NULL
 AND (
     SELECT coverage.is_automatic FROM mdm_automatic_declarative_sync_coverage coverage
     WHERE coverage.queue_id=queue.id AND coverage.enrolment_id=sync.enrolment_id
       AND coverage.authentication_generation=sync.authentication_generation
       AND coverage.declarations_token=sync.declarations_token
 )
 AND NOT EXISTS (SELECT 1 FROM mdm_profile_command_ownership profile WHERE profile.queue_id=queue.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_command_results result WHERE result.queue_id=queue.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_command_result_history history WHERE history.queue_id=queue.id)
 AND NOT EXISTS (SELECT 1 FROM mdm_command_queue_alarms alarm WHERE alarm.queue_id=queue.id);

-- name: GetMDMStatusSubscriptionEligibility :one
SELECT enrolment.enabled AND NOT enrolment.checked_out AND state.enrolment_id IS NOT NULL AS eligible
FROM mdm_enrolments enrolment
LEFT JOIN mdm_enrolment_declarative_state state ON state.enrolment_id = enrolment.id
WHERE enrolment.id = sqlc.arg(enrolment_id);

-- name: MarkMDMDeclarationStatusManifestRecomputeFailure :exec
UPDATE mdm_declaration_status_ingest
SET manifest_recompute_failed_at = clock_timestamp()
WHERE enrolment_id = sqlc.arg(enrolment_id);

-- name: MarkMDMDeclarationManifestStaleAnswer :execrows
WITH marked AS (
 UPDATE mdm_declaration_status_ingest ingest SET manifest_recompute_failed_at=clock_timestamp()
 FROM mdm_enrolments enrolment JOIN mdm_devices device USING (device_channel_id)
 WHERE ingest.enrolment_id=sqlc.arg(enrolment_id) AND enrolment.id=ingest.enrolment_id
   AND ingest.authentication_generation=device.authentication_generation
   AND device.authentication_generation=sqlc.arg(authentication_generation)::uuid
 RETURNING ingest.enrolment_id, ingest.authentication_generation, ingest.manifest_recompute_failed_at
)
INSERT INTO mdm_declarative_manifest_diagnostics (enrolment_id, authentication_generation, marked_at, kind)
SELECT enrolment_id, authentication_generation, manifest_recompute_failed_at, 'stale-answer' FROM marked
ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,
 marked_at=EXCLUDED.marked_at, kind=EXCLUDED.kind;

-- name: RecordMDMDeclarationManifestEvaluationFailure :exec
INSERT INTO mdm_declarative_manifest_diagnostics (enrolment_id, authentication_generation, marked_at, kind)
SELECT ingest.enrolment_id, ingest.authentication_generation, ingest.manifest_recompute_failed_at, 'evaluation-failed'
FROM mdm_declaration_status_ingest ingest
JOIN mdm_enrolments enrolment ON enrolment.id=ingest.enrolment_id
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
WHERE ingest.enrolment_id=sqlc.arg(enrolment_id) AND ingest.manifest_recompute_failed_at IS NOT NULL
 AND ingest.authentication_generation=device.authentication_generation
ON CONFLICT (enrolment_id) DO UPDATE SET authentication_generation=EXCLUDED.authentication_generation,
 marked_at=EXCLUDED.marked_at, kind=EXCLUDED.kind;

-- name: GetMDMEnrolmentDeviceFacts :one
SELECT device_facts FROM mdm_enrolment_device_facts WHERE enrolment_id = sqlc.arg(enrolment_id);

-- name: UpsertMDMEnrolmentDeviceFacts :exec
INSERT INTO mdm_enrolment_device_facts (enrolment_id, projection_version, device_facts, last_applied_report_id, updated_at, authentication_generation)
VALUES (sqlc.arg(enrolment_id), sqlc.arg(projection_version)::integer, sqlc.arg(device_facts)::jsonb, sqlc.arg(last_applied_report_id), sqlc.arg(updated_at), sqlc.narg(authentication_generation)::uuid)
ON CONFLICT (enrolment_id) DO UPDATE SET projection_version = EXCLUDED.projection_version, device_facts = EXCLUDED.device_facts,
last_applied_report_id = EXCLUDED.last_applied_report_id, updated_at = EXCLUDED.updated_at, authentication_generation = EXCLUDED.authentication_generation;

-- name: GetMDMDeclarativeManifest :many
SELECT declaration.declaration_class,
       declaration.declaration_type,
       declaration.identifier,
       revision.server_token,
       revision.payload,
       COALESCE(manifest.manifest_generation, 0)::bigint AS manifest_generation
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
LEFT JOIN mdm_enrolment_declaration_manifests AS manifest ON manifest.enrolment_id = assignment.enrolment_id
WHERE assignment.enrolment_id = sqlc.arg(enrolment_id)
ORDER BY declaration.identifier;

-- name: ListMDMDevicePlatformSSO :many
SELECT e.id AS enrolment_id, d.identifier, r.payload, r.server_token
FROM mdm_enrolments requested
JOIN mdm_enrolments e ON e.device_channel_id=requested.device_channel_id
JOIN mdm_declaration_assignments a ON a.enrolment_id=e.id
JOIN mdm_declarations d ON d.id=a.declaration_id
JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
WHERE requested.id=sqlc.arg(enrolment_id) AND e.enabled AND NOT e.checked_out
  AND d.declaration_type='com.apple.configuration.extensible-sso' AND r.payload ? 'PlatformSSO'
ORDER BY d.identifier, e.user_channel_id IS NOT NULL, e.id;

-- name: GetMDMDeclarationPayload :one
SELECT declaration.declaration_class,
       declaration.declaration_type,
       declaration.identifier,
       revision.server_token,
       revision.payload,
       assignment.id AS assignment_id,
       revision.id AS revision_id
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
WHERE assignment.enrolment_id = sqlc.arg(enrolment_id)
  AND declaration.identifier = sqlc.arg(identifier);

-- name: GetMDMDeclarationByID :one
SELECT declaration.declaration_class,
       declaration.declaration_type,
       declaration.identifier,
       revision.payload
FROM mdm_declarations AS declaration
LEFT JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
WHERE declaration.id = sqlc.arg(id);

-- name: GetMDMDeclarationOrigin :one
-- Legacy declarations are profile-owned. Operator mutation paths must read the
-- persisted origin under the same declaration/manifest lock before assigning
-- or unassigning a declaration by ID.
SELECT origin
FROM mdm_declarations
WHERE id = sqlc.arg(id);

-- name: ListMDMDeclarationValidationRows :many
SELECT declaration.declaration_class,
       declaration.declaration_type,
       declaration.identifier,
       revision.payload
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
LEFT JOIN mdm_declaration_revisions AS revision ON revision.id = declaration.current_revision_id
WHERE assignment.enrolment_id = sqlc.arg(enrolment_id)
ORDER BY declaration.identifier;

-- name: GetMDMDeclarationAsset :one
SELECT asset.content_type, asset.content, asset.content_length, asset.content_sha256
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_assets AS asset ON asset.declaration_id = declaration.id
WHERE assignment.enrolment_id = sqlc.arg(enrolment_id)
  AND declaration.identifier = sqlc.arg(identifier)
  AND asset.content_key_version IS NULL;

-- name: GetMDMDeclarationValidationTarget :one
SELECT enrolment_id AS id, normalised_id, device_channel_id, user_channel_id, enrolment_type,
       COALESCE(target.operating_system,'') AS operating_system, COALESCE(target.os_version,'') AS os_version, channel,
       COALESCE(nullable_axis.empty_axis,CASE WHEN enrollment='user' OR supervision_known THEN enrollment ELSE NULL::text END) AS enrollment, scope,
       platform, model_family, supervision_known, supervised, ade, shared_ipad
FROM mdm_enrolment_validation_target target
LEFT JOIN (SELECT NULL::text AS empty_axis) nullable_axis ON true
WHERE enrolment_id=sqlc.arg(enrolment_id) AND enabled AND NOT checked_out;

-- recomputation needs the target shape even while an enrolment is disabled so
-- cleanup mutations can retain their existing behaviour. It is never an
-- authorization query.
-- name: GetMDMDeclarationManifestTarget :one
SELECT enrolment_id AS id, normalised_id, device_channel_id, user_channel_id, enrolment_type,
       COALESCE(target.operating_system,'') AS operating_system, COALESCE(target.os_version,'') AS os_version, channel,
       COALESCE(nullable_axis.empty_axis,CASE WHEN enrollment='user' OR supervision_known THEN enrollment ELSE NULL::text END) AS enrollment, scope,
       platform, model_family, supervision_known, supervised, ade, shared_ipad
FROM mdm_enrolment_validation_target target
LEFT JOIN (SELECT NULL::text AS empty_axis) nullable_axis ON true
WHERE enrolment_id=sqlc.arg(enrolment_id);

-- name: GetMDMEnrolmentDeclarativeCapabilities :one
SELECT CASE WHEN EXISTS (
 SELECT 1 FROM mdm_declaration_status_facts capability
 WHERE capability.enrolment_id=enrolment.id AND capability.path='management.client-capabilities'
 AND EXISTS (
 SELECT 1 FROM mdm_declaration_status_reports generation_report
 JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
 JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
 WHERE generation_report.id=capability.report_id AND generation_report.enrolment_id=capability.enrolment_id
 AND generation_device.authentication_generation IS NOT NULL
 AND generation_report.authentication_generation=generation_device.authentication_generation))
 THEN enrolment.ddm_client_capabilities ELSE '{}'::jsonb END AS ddm_client_capabilities
FROM mdm_enrolments enrolment
WHERE enrolment.id = sqlc.arg(enrolment_id);

-- name: GetMDMDeclarationStatusSigner :one
SELECT enrolment.id
FROM mdm_enrolments enrolment
JOIN mdm_certificate_auth_associations association USING(device_channel_id)
LEFT JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
WHERE enrolment.id=sqlc.arg(enrolment_id)
 AND enrolment.normalised_id=sqlc.arg(normalised_id)
 AND enrolment.device_channel_id=sqlc.arg(device_channel_id)
 AND enrolment.user_channel_id IS NOT DISTINCT FROM sqlc.narg(user_channel_id)::text
 AND enrolment.enrolment_type=sqlc.arg(enrolment_type)
 AND enrolment.enabled AND NOT enrolment.checked_out
 AND EXISTS(SELECT 1 FROM mdm_enrolment_declarative_state state WHERE state.enrolment_id=enrolment.id)
 AND association.certificate_sha256=sqlc.arg(certificate_sha256)::bytea
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=enrolment.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING(challenge_sha256) WHERE issued.certificate_sha256=association.certificate_sha256)
 AND (NOT sqlc.arg(require_issued_identity)::boolean OR (identity.certificate_sha256 IS NOT NULL AND EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued WHERE issued.certificate_sha256=identity.certificate_sha256)))
 AND (identity.certificate_sha256 IS NULL OR (identity.certificate_der=sqlc.arg(certificate_der)::bytea AND identity.certificate_sha256=sha256(sqlc.arg(certificate_der)::bytea) AND identity.device_channel_id=enrolment.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()));

-- name: GetMDMEnabledEnrolmentIDByNormalisedID :one
SELECT id
FROM mdm_enrolments
WHERE normalised_id = sqlc.arg(normalised_id)
  AND enabled;

-- name: CreateMDMDeclaration :exec
INSERT INTO mdm_declarations (id, declaration_class, declaration_type, identifier)
VALUES (sqlc.arg(id), sqlc.arg(declaration_class), sqlc.arg(declaration_type), sqlc.arg(identifier));

-- name: CreateMDMDeclarationAssignment :exec
INSERT INTO mdm_declaration_assignments (id, declaration_id, enrolment_id)
VALUES (sqlc.arg(id), sqlc.arg(declaration_id), sqlc.arg(enrolment_id))
ON CONFLICT (declaration_id, enrolment_id) DO NOTHING;

-- name: DeleteMDMDeclarationAssignment :execrows
DELETE FROM mdm_declaration_assignments
WHERE declaration_id = sqlc.arg(declaration_id)
  AND enrolment_id = sqlc.arg(enrolment_id);

-- name: ListMDMDeclarationAssignmentEnrolments :many
SELECT enrolment_id
FROM mdm_declaration_assignments
WHERE declaration_id = sqlc.arg(declaration_id)
ORDER BY enrolment_id;

-- name: LockMDMDeclarationManifest :exec
SELECT pg_advisory_xact_lock(
    ('x' || substr(replace(sqlc.arg(declaration_id)::uuid::text, '-', ''), 1, 8))::bit(32)::integer,
    ('x' || substr(replace(sqlc.arg(declaration_id)::uuid::text, '-', ''), 9, 8))::bit(32)::integer
);

-- name: LockMDMEnrolmentDeclarationManifest :exec
SELECT pg_advisory_xact_lock(
    hashtextextended(
        'brewmdm.ddm.enrolment-manifest:' || sqlc.arg(enrolment_id)::uuid::text,
        0
    )
);

-- name: CreateMDMDeclarationRevision :one
INSERT INTO mdm_declaration_revisions (id, declaration_id, payload, payload_digest, server_token)
VALUES (
    sqlc.arg(id), sqlc.arg(declaration_id), sqlc.arg(payload)::jsonb,
    decode(repeat('00', 32), 'hex'), ''
)
RETURNING server_token;

-- name: SetMDMDeclarationCurrentRevision :execrows
UPDATE mdm_declarations AS declaration
SET current_revision_id = revision.id,
    updated_at = clock_timestamp()
FROM mdm_declaration_revisions AS revision
WHERE declaration.id = sqlc.arg(declaration_id)
  AND revision.id = sqlc.arg(revision_id)
  AND revision.declaration_id = declaration.id;

-- name: CreateMDMDeclarationAsset :exec
INSERT INTO mdm_declaration_assets (
    declaration_id, content_type, content, content_length, content_sha256, content_key_version
) VALUES (
    sqlc.arg(declaration_id), sqlc.arg(content_type), sqlc.arg(content),
    octet_length(sqlc.arg(content)::bytea), sha256(sqlc.arg(content)::bytea), sqlc.narg(content_key_version)::integer
);

-- name: InsertMDMDeclarationStatusReport :one
INSERT INTO mdm_declaration_status_reports (id, enrolment_id, report, report_digest, authentication_generation)
VALUES (
    sqlc.arg(id), sqlc.arg(enrolment_id), sqlc.arg(report)::jsonb,
    sha256(convert_to(sqlc.arg(report)::jsonb::text, 'UTF8')), sqlc.narg(authentication_generation)::uuid
)
ON CONFLICT (enrolment_id, report_digest, authentication_generation) DO NOTHING
RETURNING id;

-- The digest intentionally repeats InsertMDMDeclarationStatusReport exactly.
-- name: GetMDMDeclarationStatusReportIDByDigest :one
SELECT id
FROM mdm_declaration_status_reports
WHERE enrolment_id = sqlc.arg(enrolment_id)
  AND report_digest = sha256(convert_to(sqlc.arg(report)::jsonb::text, 'UTF8'))
  AND authentication_generation IS NOT DISTINCT FROM sqlc.narg(authentication_generation)::uuid;

-- The applied cursor, not last_report_id, is the replay authority. A digest
-- conflict is a replay only when the conflicting row is the one this enrolment
-- last projected. pgx.ErrNoRows means no cursor row exists yet, which is not a
-- replay. NULL legacy cursors retain digest-replay idempotency only; they do
-- not grant model-target authority or retained error-state attribution.
-- name: GetMDMDeclarationStatusModelTargetState :one
SELECT CASE WHEN report.id IS NOT NULL AND report.authentication_generation IS NOT DISTINCT FROM device.authentication_generation THEN ingest.last_applied_report_id ELSE NULL::uuid END AS last_applied_report_id,
       CASE WHEN ingest.authentication_generation=device.authentication_generation THEN ingest.model_target_error_paths ELSE ARRAY[]::text[] END AS model_target_error_paths
FROM mdm_declaration_status_ingest ingest
LEFT JOIN mdm_declaration_status_reports report ON report.id=ingest.last_applied_report_id AND report.enrolment_id=ingest.enrolment_id
JOIN mdm_enrolments enrolment ON enrolment.id=ingest.enrolment_id
JOIN mdm_devices device ON device.device_channel_id=enrolment.device_channel_id
WHERE ingest.enrolment_id = sqlc.arg(enrolment_id)
  AND ingest.authentication_generation IS NOT DISTINCT FROM device.authentication_generation;

-- name: GetMDMDeclarationStatusObservedAt :one
SELECT clock_timestamp();

-- name: DeleteMDMDeclarationStatusFacts :exec
DELETE FROM mdm_declaration_status_facts
WHERE enrolment_id = sqlc.arg(enrolment_id)
  AND path = ANY(sqlc.arg(paths)::text[]);

-- name: DeleteAllMDMDeclarationStatusFacts :exec
DELETE FROM mdm_declaration_status_facts
WHERE enrolment_id = sqlc.arg(enrolment_id);

-- name: InsertMDMDeclarationStatusFact :exec
INSERT INTO mdm_declaration_status_facts (enrolment_id, status_item, path, value, report_id, observed_at)
VALUES (sqlc.arg(enrolment_id), sqlc.arg(status_item), sqlc.arg(path), sqlc.arg(value)::jsonb, sqlc.arg(report_id), sqlc.arg(observed_at));

-- name: UpdateMDMEnrolmentDeclarativeCapabilities :execrows
UPDATE mdm_enrolments
SET ddm_client_capabilities = sqlc.arg(ddm_client_capabilities)::jsonb,
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id)
  AND ddm_client_capabilities IS DISTINCT FROM sqlc.arg(ddm_client_capabilities)::jsonb;

-- name: UpsertMDMDeclarationStatusIngest :exec
INSERT INTO mdm_declaration_status_ingest (enrolment_id, last_report_id, last_report_at, last_full_report_at, capabilities_observed_at, applied_tally, replay_tally, dropped_tally, unknown_tally, last_applied_report_id, manifest_recompute_failed_at, model_target_error_paths, authentication_generation)
VALUES (sqlc.arg(enrolment_id), sqlc.arg(last_report_id), sqlc.arg(last_report_at), sqlc.narg(last_full_report_at), sqlc.narg(capabilities_observed_at), sqlc.arg(applied_tally), sqlc.arg(replay_tally), sqlc.arg(dropped_tally), sqlc.arg(unknown_tally), sqlc.narg(last_applied_report_id), sqlc.narg(manifest_recompute_failed_at), sqlc.arg(model_target_error_paths)::text[], sqlc.narg(authentication_generation)::uuid)
ON CONFLICT (enrolment_id) DO UPDATE
SET last_report_id = EXCLUDED.last_report_id, last_report_at = EXCLUDED.last_report_at,
    last_full_report_at = COALESCE(EXCLUDED.last_full_report_at, mdm_declaration_status_ingest.last_full_report_at),
    capabilities_observed_at = COALESCE(EXCLUDED.capabilities_observed_at, mdm_declaration_status_ingest.capabilities_observed_at),
    applied_tally = mdm_declaration_status_ingest.applied_tally + EXCLUDED.applied_tally,
    replay_tally = mdm_declaration_status_ingest.replay_tally + EXCLUDED.replay_tally,
    -- What was left out since the last full report was applied, in the order
    -- reports are applied; the device record shows it.
    dropped_tally = CASE
      WHEN EXCLUDED.last_full_report_at IS NOT NULL
        OR EXCLUDED.authentication_generation IS DISTINCT FROM mdm_declaration_status_ingest.authentication_generation
      THEN EXCLUDED.dropped_tally
      ELSE mdm_declaration_status_ingest.dropped_tally + EXCLUDED.dropped_tally END,
    unknown_tally = mdm_declaration_status_ingest.unknown_tally + EXCLUDED.unknown_tally,
    model_target_error_paths = EXCLUDED.model_target_error_paths,
    authentication_generation = EXCLUDED.authentication_generation,
    last_applied_report_id = COALESCE(EXCLUDED.last_applied_report_id, mdm_declaration_status_ingest.last_applied_report_id),
    manifest_recompute_failed_at = CASE
      WHEN EXCLUDED.manifest_recompute_failed_at IS NOT NULL THEN EXCLUDED.manifest_recompute_failed_at
      WHEN EXCLUDED.authentication_generation IS NOT NULL
        AND EXCLUDED.authentication_generation = mdm_declaration_status_ingest.authentication_generation
      THEN mdm_declaration_status_ingest.manifest_recompute_failed_at
      ELSE NULL END;

-- No row means there was no failure to clear; nothing is then locked, so a
-- device read can record one while another transaction holds the target scope.
-- name: ClearMDMDeclarationStatusManifestRecomputeFailure :one
UPDATE mdm_declaration_status_ingest AS ingest
SET manifest_recompute_failed_at = NULL
WHERE ingest.enrolment_id = sqlc.arg(enrolment_id)
  AND ingest.manifest_recompute_failed_at IS NOT NULL
RETURNING EXISTS (
    SELECT 1
    FROM mdm_enrolments AS enrolment
    JOIN mdm_devices AS device ON device.device_channel_id = enrolment.device_channel_id
    WHERE enrolment.id = ingest.enrolment_id
      AND device.authentication_generation = ingest.authentication_generation
) AS current_generation;

-- name: UpsertMDMEnrolmentDeclarationManifest :one
INSERT INTO mdm_enrolment_declaration_manifests (
    enrolment_id, declarations_token, manifest, manifest_generation
) VALUES (
    sqlc.arg(enrolment_id), sqlc.arg(declarations_token), sqlc.arg(manifest)::jsonb,
    sqlc.arg(manifest_generation)
)
ON CONFLICT (enrolment_id) DO UPDATE
SET declarations_token = CASE
        WHEN mdm_enrolment_declaration_manifests.declarations_token IS DISTINCT FROM EXCLUDED.declarations_token
            THEN EXCLUDED.declarations_token
        ELSE mdm_enrolment_declaration_manifests.declarations_token
    END,
    manifest = CASE
        WHEN mdm_enrolment_declaration_manifests.declarations_token IS DISTINCT FROM EXCLUDED.declarations_token
            THEN EXCLUDED.manifest
        ELSE mdm_enrolment_declaration_manifests.manifest
    END,
    manifest_generation = CASE
        WHEN mdm_enrolment_declaration_manifests.declarations_token IS DISTINCT FROM EXCLUDED.declarations_token
            THEN mdm_enrolment_declaration_manifests.manifest_generation + 1
        ELSE mdm_enrolment_declaration_manifests.manifest_generation
    END,
    computed_at = CASE
        WHEN mdm_enrolment_declaration_manifests.declarations_token IS DISTINCT FROM EXCLUDED.declarations_token
            THEN clock_timestamp()
        ELSE mdm_enrolment_declaration_manifests.computed_at
    END
RETURNING declarations_token, manifest, manifest_generation;

-- name: GetMDMEnrolmentDeclarationManifest :one
SELECT declarations_token, manifest, manifest_generation
FROM mdm_enrolment_declaration_manifests
WHERE enrolment_id = sqlc.arg(enrolment_id);

-- name: InsertMDMEnrolmentDeclarativeState :exec
INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by)
VALUES (sqlc.arg(enrolment_id), sqlc.arg(enabled_by))
ON CONFLICT (enrolment_id) DO NOTHING;

-- name: GetMDMEnrolmentDeclarativeState :one
SELECT enrolment_id, enabled_at, enabled_by
FROM mdm_enrolment_declarative_state
WHERE enrolment_id = sqlc.arg(enrolment_id);

-- name: ListMDMDeclarativeReadReceipts :many
WITH receipts AS (
    SELECT command.command_uuid, queue_entry.id AS queue_id, command.created_at AS requested_at,
           queue_entry.state AS queue_stage, result.status AS result_stage,
           result.received_at, command.raw_payload
    FROM mdm_enrolment_queue AS queue_entry
    JOIN mdm_commands AS command ON command.id = queue_entry.command_id
    LEFT JOIN mdm_command_results AS result ON result.queue_id = queue_entry.id
    WHERE queue_entry.enrolment_id = sqlc.arg(enrolment_id)
      AND command.request_type = 'DeclarativeManagement'
    ORDER BY command.created_at DESC, command.command_uuid DESC
    LIMIT sqlc.arg(maximum_items)
), failure_stages AS (
    SELECT receipt.queue_id, alarm.alarm_kind AS failure_stage
    FROM receipts AS receipt
    LEFT JOIN LATERAL (
        SELECT alarm_kind
        FROM mdm_command_queue_alarms
        WHERE queue_id = receipt.queue_id
        ORDER BY created_at DESC, alarm_kind DESC
        LIMIT 1
    ) AS alarm ON true
)
SELECT receipt.command_uuid, receipt.queue_id, receipt.requested_at, receipt.queue_stage,
       receipt.result_stage, receipt.received_at, failure_stage.failure_stage, receipt.raw_payload
FROM receipts AS receipt
LEFT JOIN failure_stages AS failure_stage ON failure_stage.queue_id = receipt.queue_id
ORDER BY receipt.requested_at DESC, receipt.command_uuid DESC;

-- name: GetMDMDeclarativeReadReceiptBudget :one
WITH limited AS (
    SELECT octet_length(command.raw_payload) AS value_bytes
    FROM mdm_enrolment_queue AS queue_entry
    JOIN mdm_commands AS command ON command.id = queue_entry.command_id
    WHERE queue_entry.enrolment_id = sqlc.arg(enrolment_id)
      AND command.request_type = 'DeclarativeManagement'
    ORDER BY command.created_at DESC, command.command_uuid DESC
    LIMIT sqlc.arg(maximum_items)
)
SELECT count(*)::bigint AS item_count,
       COALESCE(sum(value_bytes), 0::bigint)::bigint AS value_bytes
FROM limited;

-- The device tab lists only facts a report of the device channel's current
-- authentication generation wrote and that remain usable. This predicate is
-- the SQL text of statusfacts.UsableStatusFactPredicate("facts"); a statusfacts
-- test keeps the two in step because sqlc cannot splice the shared predicate.
-- name: ListMDMDeclarativeReadStatusFacts :many
SELECT facts.path, facts.status_item AS source, facts.value, facts.observed_at
FROM mdm_declaration_status_facts AS facts
WHERE facts.enrolment_id = sqlc.arg(enrolment_id)
  AND EXISTS (
        SELECT 1 FROM mdm_declaration_status_reports generation_report
        JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
        JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
        WHERE generation_report.id=facts.report_id AND generation_report.enrolment_id=facts.enrolment_id
        AND generation_device.authentication_generation IS NOT NULL
        AND generation_report.authentication_generation=generation_device.authentication_generation)
  AND CASE facts.path
    WHEN 'management.declarations[unavailable]' THEN false
    WHEN 'management.declarations' THEN NOT EXISTS (
      SELECT 1 FROM mdm_declaration_status_facts declaration_error
      WHERE declaration_error.enrolment_id=facts.enrolment_id
        AND declaration_error.path='management.declarations[unavailable]'
        AND EXISTS (
          SELECT 1 FROM mdm_declaration_status_reports generation_report
          JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
          JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
          WHERE generation_report.id=declaration_error.report_id AND generation_report.enrolment_id=declaration_error.enrolment_id
          AND generation_device.authentication_generation IS NOT NULL
          AND generation_report.authentication_generation=generation_device.authentication_generation))
    ELSE true END
ORDER BY facts.path
LIMIT sqlc.arg(maximum_items);

-- name: GetMDMDeclarativeReadStatusFactBudget :one
WITH limited AS (
    SELECT octet_length(facts.path) + octet_length(facts.status_item) + octet_length(facts.value::text) AS value_bytes
    FROM mdm_declaration_status_facts AS facts
    WHERE facts.enrolment_id = sqlc.arg(enrolment_id)
      AND EXISTS (
        SELECT 1 FROM mdm_declaration_status_reports generation_report
        JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
        JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
        WHERE generation_report.id=facts.report_id AND generation_report.enrolment_id=facts.enrolment_id
        AND generation_device.authentication_generation IS NOT NULL
        AND generation_report.authentication_generation=generation_device.authentication_generation)
      AND CASE facts.path
        WHEN 'management.declarations[unavailable]' THEN false
        WHEN 'management.declarations' THEN NOT EXISTS (
          SELECT 1 FROM mdm_declaration_status_facts declaration_error
          WHERE declaration_error.enrolment_id=facts.enrolment_id
            AND declaration_error.path='management.declarations[unavailable]'
            AND EXISTS (
              SELECT 1 FROM mdm_declaration_status_reports generation_report
              JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
              JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
              WHERE generation_report.id=declaration_error.report_id AND generation_report.enrolment_id=declaration_error.enrolment_id
              AND generation_device.authentication_generation IS NOT NULL
              AND generation_report.authentication_generation=generation_device.authentication_generation))
        ELSE true END
    ORDER BY facts.path
    LIMIT sqlc.arg(maximum_items)
)
SELECT count(*)::bigint AS item_count,
       COALESCE(sum(value_bytes), 0::bigint)::bigint AS value_bytes
FROM limited;

-- name: ListMDMDeclarativeReadInventoryFacts :many
-- The iOS installed-application envelope is read by the enrolment detail,
-- never in this raw list: a full app list must not spend the channel budget.
SELECT path, request_type AS source, value, observed_at
FROM mdm_inventory_facts
WHERE enrolment_id = sqlc.arg(enrolment_id) AND path <> sqlc.arg(excluded_path)::text
ORDER BY path
LIMIT sqlc.arg(maximum_items);

-- name: GetMDMDeclarativeReadInventoryFactBudget :one
WITH limited AS (
    SELECT octet_length(path) + octet_length(request_type) + octet_length(value::text) AS value_bytes
    FROM mdm_inventory_facts
    WHERE enrolment_id = sqlc.arg(enrolment_id) AND path <> sqlc.arg(excluded_path)::text
    ORDER BY path
    LIMIT sqlc.arg(maximum_items)
)
SELECT count(*)::bigint AS item_count,
       COALESCE(sum(value_bytes), 0::bigint)::bigint AS value_bytes
FROM limited;


-- name: SelectMDMAssetForIdentityDigest :many
SELECT asset.content_type, asset.content, asset.content_length, asset.content_sha256
FROM mdm_scep_identities AS identity
JOIN mdm_certificate_auth_associations AS association
  ON association.certificate_sha256 = identity.certificate_sha256
 AND association.device_channel_id = identity.device_channel_id
JOIN mdm_enrolments AS enrolment
  ON enrolment.device_channel_id = association.device_channel_id
JOIN mdm_enrolment_declarative_state AS ddm ON ddm.enrolment_id = enrolment.id
JOIN mdm_declaration_assignments AS assignment ON assignment.enrolment_id = enrolment.id
JOIN mdm_declarations AS declaration ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_assets AS asset ON asset.declaration_id = declaration.id
WHERE identity.certificate_sha256 = sqlc.arg(certificate_sha256)
  AND identity.certificate_der = sqlc.arg(certificate_der)
  AND identity.revoked_at IS NULL
  AND identity.expires_at > clock_timestamp()
  AND identity.device_channel_id IS NOT NULL
  AND (SELECT count(*) FROM mdm_certificate_auth_associations AS sole
       WHERE sole.certificate_sha256 = identity.certificate_sha256) = 1
  AND enrolment.user_channel_id IS NULL
  AND enrolment.enrolment_type IN ('device', 'user-enrollment-device')
  AND enrolment.enabled
  AND NOT enrolment.checked_out
  AND declaration.id = sqlc.arg(declaration_id)
  AND declaration.declaration_class = 'asset'
  AND asset.content_key_version IS NULL
LIMIT 2;

-- name: GetMDMDeclarationAssetByID :one
SELECT content_type, content, content_length, content_sha256
FROM mdm_declaration_assets
WHERE declaration_id = sqlc.arg(declaration_id) AND content_key_version IS NULL;
