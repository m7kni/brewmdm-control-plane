-- name: GetMDMBetaCurrentRevisionBinding :one
SELECT binding.declaration_id,
       binding.revision_id,
       binding.choice_id,
       binding.material_id,
       binding.assignment_receipt_id,
       binding.server_token
FROM mdm_declaration_assignments AS assignment
JOIN mdm_declarations AS declaration
  ON declaration.id = assignment.declaration_id
JOIN mdm_declaration_revisions AS revision
  ON revision.id = declaration.current_revision_id
 AND revision.declaration_id = declaration.id
JOIN mdm_beta_revision_bindings AS binding
  ON binding.revision_id = revision.id
 AND binding.declaration_id = declaration.id
 AND binding.enrolment_id = assignment.enrolment_id
 AND binding.authentication_generation = sqlc.arg(authentication_generation)
JOIN mdm_beta_publication_choices AS choice
  ON choice.id = binding.choice_id
JOIN mdm_beta_publication_material AS material
  ON material.id = binding.material_id
WHERE assignment.enrolment_id = sqlc.arg(enrolment_id)
  AND declaration.identifier = sqlc.arg(identifier)
  AND declaration.declaration_class = 'configuration'
  AND declaration.declaration_type = 'com.apple.configuration.softwareupdate.settings'
  AND revision.server_token = sqlc.arg(server_token)
  AND binding.server_token = revision.server_token
  AND binding.material_id = sqlc.arg(material_id)
  AND choice.active
  AND material.withdrawn_at IS NULL
  AND material.credential_revision IS NOT NULL
  AND material.credential_revision = choice.credential_revision
  AND material.server_id = choice.server_id
  AND material.seeding_period = choice.seeding_period
  AND material.operating_system = choice.operating_system;

-- name: GetMDMBetaManifestPolicy :one
-- Discovery is metadata only. Never select sealed material or use an old
-- generation's binding. The signed fetch repeats the full assignment proof.
SELECT c.policy_mode
FROM mdm_enrolments e
JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
JOIN mdm_declaration_assignments a ON a.enrolment_id=e.id
JOIN mdm_declarations decl ON decl.id=a.declaration_id
JOIN mdm_declaration_revisions rev ON rev.id=decl.current_revision_id
LEFT JOIN mdm_beta_revision_bindings b ON b.revision_id=rev.id AND b.enrolment_id=e.id
 AND b.authentication_generation=d.authentication_generation AND b.server_token=rev.server_token
JOIN mdm_beta_publication_choices c ON c.serial_number=d.serial_number AND c.active
 AND c.operating_system=d.operating_system
WHERE e.id=sqlc.arg(enrolment_id) AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
 AND decl.identifier=sqlc.arg(identifier) AND rev.server_token=sqlc.arg(server_token)
 AND ((c.policy_mode='disallow' AND decl.identifier='app.brewmdm.beta.' || c.id::text
       AND rev.payload='{"Beta":{"ProgramEnrollment":"AlwaysOff"}}'::jsonb)
 OR (e.ade AND b.choice_id=c.id AND c.policy_mode IN ('offer','require')
     AND EXISTS (SELECT 1 FROM mdm_beta_publication_material m
       JOIN mdm_instance_credentials cr ON cr.server_uuid=m.server_id AND cr.credential_kind='ade-token'
         AND cr.secret_version_locator=m.credential_revision::text AND cr.expires_at>clock_timestamp()
       JOIN mdm_ade_devices device ON device.server_id=m.server_id AND device.serial_number=d.serial_number
         AND NOT device.deleted AND device.document->>'profile_uuid'=c.profile_uuid
         AND device.document->>'serial_number'=d.serial_number AND device.document->>'device_family'=d.model_family
         AND device.document->>'profile_status' IN ('assigned','pushed')
       JOIN mdm_ade_sync_state sync_state ON sync_state.server_id=m.server_id
         AND sync_state.credential_version=m.credential_revision::text
       WHERE m.id=b.material_id AND m.withdrawn_at IS NULL AND m.operating_system=c.operating_system
         AND m.server_id=c.server_id AND m.credential_revision=c.credential_revision AND m.seeding_period=c.seeding_period)));

-- name: InsertMDMBetaDeclarationIssuance :one
INSERT INTO mdm_beta_declaration_issuances (
    enrolment_id,
    authentication_generation,
    declaration_id,
    revision_id,
    declaration_identifier,
    server_token,
    material_id,
    assignment_receipt_id
)
VALUES (
    sqlc.arg(enrolment_id),
    sqlc.arg(authentication_generation),
    sqlc.arg(declaration_id),
    sqlc.arg(revision_id),
    sqlc.arg(declaration_identifier),
    sqlc.arg(server_token),
    sqlc.arg(material_id),
    sqlc.arg(assignment_receipt_id)
)
RETURNING issued_seq;

-- name: ListLatestMDMBetaDeclarationIssuancesForGeneration :many
SELECT DISTINCT ON (declaration_identifier)
    declaration_identifier,
    server_token,
    issued_seq
FROM mdm_beta_declaration_issuances
WHERE enrolment_id = sqlc.arg(enrolment_id)
  AND authentication_generation = sqlc.arg(authentication_generation)
ORDER BY declaration_identifier, issued_seq DESC;
