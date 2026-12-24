-- name: UpsertMDMDevice :exec
INSERT INTO mdm_devices (
    device_channel_id, serial_number, hardware_udid, provisioning_udid,
    model_identifier, operating_system, os_version, apple_silicon, updated_at
) VALUES (
    sqlc.arg(device_channel_id), sqlc.narg(serial_number), sqlc.narg(hardware_udid), sqlc.narg(provisioning_udid),
    sqlc.narg(model_identifier), sqlc.narg(operating_system), sqlc.narg(os_version), sqlc.narg(apple_silicon), sqlc.arg(updated_at)
)
ON CONFLICT (device_channel_id) DO UPDATE SET
    serial_number = EXCLUDED.serial_number,
    hardware_udid = EXCLUDED.hardware_udid,
    provisioning_udid = EXCLUDED.provisioning_udid,
    -- This generic writer cannot attest a discriminator for its replacement facts.
    platform = NULL,
    model_family = NULL,
    model_identifier = EXCLUDED.model_identifier,
    operating_system = EXCLUDED.operating_system,
    os_version = EXCLUDED.os_version,
    apple_silicon = EXCLUDED.apple_silicon,
    updated_at = EXCLUDED.updated_at;

-- name: UpsertMDMUser :one
INSERT INTO mdm_users (user_channel_id, device_channel_id, short_name, long_name, updated_at)
VALUES (sqlc.arg(user_channel_id), sqlc.arg(device_channel_id), sqlc.narg(short_name), sqlc.narg(long_name), sqlc.arg(updated_at))
ON CONFLICT (user_channel_id) DO UPDATE SET
    device_channel_id = EXCLUDED.device_channel_id,
    short_name = EXCLUDED.short_name,
    long_name = EXCLUDED.long_name,
    updated_at = EXCLUDED.updated_at
RETURNING created_at;

-- TokenUpdate is the sole state transition that enables an enrolment.
-- name: UpsertMDMEnrolmentTokenUpdate :one
INSERT INTO mdm_enrolments (
    id, normalised_id, device_channel_id, user_channel_id, enrolment_type,
    topic, push_magic, token_hex, enabled, token_update_tally, last_seen_at,
    access_rights, server_capabilities, supervised, ddm_declarations_token,
    ddm_client_capabilities, updated_at
) VALUES (
    sqlc.arg(id), sqlc.arg(normalised_id), sqlc.arg(device_channel_id), sqlc.narg(user_channel_id), sqlc.arg(enrolment_type),
    sqlc.arg(topic), sqlc.arg(push_magic), sqlc.arg(token_hex), true, 1, sqlc.arg(last_seen_at),
    sqlc.arg(access_rights), sqlc.arg(server_capabilities), sqlc.narg(supervised), sqlc.narg(ddm_declarations_token),
    sqlc.arg(ddm_client_capabilities), sqlc.arg(updated_at)
)
ON CONFLICT (normalised_id) DO UPDATE SET
    device_channel_id = EXCLUDED.device_channel_id,
    user_channel_id = EXCLUDED.user_channel_id,
    enrolment_type = EXCLUDED.enrolment_type,
    topic = EXCLUDED.topic,
    push_magic = EXCLUDED.push_magic,
    token_hex = EXCLUDED.token_hex,
    enabled = true,
    token_update_tally = mdm_enrolments.token_update_tally + 1,
    last_seen_at = EXCLUDED.last_seen_at,
    access_rights = EXCLUDED.access_rights,
    server_capabilities = EXCLUDED.server_capabilities,
    supervised = COALESCE(EXCLUDED.supervised, mdm_enrolments.supervised),
    ddm_declarations_token = EXCLUDED.ddm_declarations_token,
    -- TokenUpdate carries no DDM status; preserve its device-reported capabilities.
    ddm_client_capabilities = mdm_enrolments.ddm_client_capabilities,
    updated_at = EXCLUDED.updated_at
WHERE NOT mdm_enrolments.checked_out
RETURNING id, token_update_tally, created_at;

-- Authenticate disables every channel on the device and clears the APNs
-- trifecta. A later TokenUpdate is required to restore enabled state.
-- name: DisableMDMDeviceEnrolmentsForAuthenticate :execrows
UPDATE mdm_enrolments
SET enabled = false,
    checked_out = false,
    token_update_tally = 0,
    topic = NULL,
    push_magic = NULL,
    token_hex = NULL,
    last_seen_at = sqlc.arg(last_seen_at),
    updated_at = sqlc.arg(updated_at)
WHERE device_channel_id = sqlc.arg(device_channel_id)
  AND (enabled OR checked_out OR token_update_tally > 0 OR topic IS NOT NULL);

-- name: DeleteMDMCertificateAssociationsForAuthenticate :execrows
DELETE FROM mdm_certificate_auth_associations
WHERE device_channel_id = sqlc.arg(device_channel_id);

-- name: InsertMDMCertificateAssociation :exec
INSERT INTO mdm_certificate_auth_associations (device_channel_id, certificate_sha256, created_at)
VALUES (sqlc.arg(device_channel_id), sqlc.arg(certificate_sha256), sqlc.arg(created_at));

-- DDM state remains scoped to the device or user channel enrolment.
-- name: UpdateMDMEnrolmentDDMState :execrows
UPDATE mdm_enrolments
SET ddm_declarations_token = sqlc.narg(ddm_declarations_token),
    ddm_client_capabilities = sqlc.arg(ddm_client_capabilities),
    updated_at = sqlc.arg(updated_at)
WHERE id = sqlc.arg(id);

-- name: UpsertMDMDeviceEscrow :exec
INSERT INTO mdm_device_escrow (
    id, device_channel_id, token_kind, dek_generation, aad_version,
    nonce, ciphertext, tag, updated_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_channel_id), sqlc.arg(token_kind), sqlc.arg(dek_generation), sqlc.arg(aad_version),
    sqlc.arg(nonce), sqlc.arg(ciphertext), sqlc.arg(tag), sqlc.arg(updated_at)
)
ON CONFLICT (device_channel_id, token_kind) DO UPDATE SET
    id = EXCLUDED.id,
    dek_generation = EXCLUDED.dek_generation,
    aad_version = EXCLUDED.aad_version,
    nonce = EXCLUDED.nonce,
    ciphertext = EXCLUDED.ciphertext,
    tag = EXCLUDED.tag,
    updated_at = EXCLUDED.updated_at;

-- name: UpsertMDMInstanceCredential :exec
INSERT INTO mdm_instance_credentials (
    credential_kind, secret_reference, secret_version_locator, push_topic,
    expires_at, account_hint, ade_cursor, ade_cursor_observed_at, updated_at
) VALUES (
    sqlc.arg(credential_kind), sqlc.arg(secret_reference), sqlc.arg(secret_version_locator), sqlc.narg(push_topic),
    sqlc.narg(expires_at), sqlc.narg(account_hint), sqlc.narg(ade_cursor), sqlc.narg(ade_cursor_observed_at), sqlc.arg(updated_at)
)
ON CONFLICT (credential_kind) DO UPDATE SET
    secret_reference = EXCLUDED.secret_reference,
    secret_version_locator = EXCLUDED.secret_version_locator,
    push_topic = EXCLUDED.push_topic,
    expires_at = EXCLUDED.expires_at,
    account_hint = EXCLUDED.account_hint,
    ade_cursor = EXCLUDED.ade_cursor,
    ade_cursor_observed_at = EXCLUDED.ade_cursor_observed_at,
    updated_at = EXCLUDED.updated_at;

-- name: UpsertMDMAgentDeviceCorrelation :exec
INSERT INTO mdm_agent_device_correlations (
    id, device_channel_id, agent_device_id, status, confidence, evidence,
    evidence_digest, evaluated_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_channel_id), sqlc.narg(agent_device_id), sqlc.arg(status), sqlc.arg(confidence),
    sqlc.arg(evidence), sqlc.arg(evidence_digest), sqlc.arg(evaluated_at)
)
ON CONFLICT (device_channel_id) DO UPDATE SET
    agent_device_id = EXCLUDED.agent_device_id,
    status = EXCLUDED.status,
    confidence = EXCLUDED.confidence,
    evidence = EXCLUDED.evidence,
    evidence_digest = EXCLUDED.evidence_digest,
    evaluated_at = EXCLUDED.evaluated_at;

-- name: RotateMDMAuthenticationGeneration :one
UPDATE mdm_devices SET authentication_generation = gen_random_uuid()
WHERE device_channel_id = sqlc.arg(device_channel_id)
RETURNING authentication_generation;
