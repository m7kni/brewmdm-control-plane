-- name: EnqueueMDMCommand :exec
INSERT INTO mdm_commands (id, command_uuid, request_type, raw_payload, expires_at)
VALUES (sqlc.arg(command_id), sqlc.arg(command_uuid), sqlc.arg(request_type), sqlc.arg(raw_payload), sqlc.arg(expires_at));

-- name: EnqueueMDMCommandForEnrolment :exec
INSERT INTO mdm_enrolment_queue (id, enrolment_id, command_id, queue_position, state)
VALUES (sqlc.arg(queue_id), sqlc.arg(enrolment_id), sqlc.arg(command_id), sqlc.arg(queue_position), 'queued');

-- name: NextMDMQueuePosition :one
SELECT COALESCE(MAX(queue_position), 0::bigint) + 1::bigint AS queue_position
FROM mdm_enrolment_queue
WHERE enrolment_id = sqlc.arg(enrolment_id);

-- Serializes position allocation and queue insertion for one enrolment.
-- FOR NO KEY UPDATE (the target mutation scope's strength) still conflicts
-- with every other enqueuer and enrolment update. FOR UPDATE would also block
-- a group writer's foreign-key share lock; profile observers enqueue through
-- this before the poll guard takes device_groups FOR SHARE, which would
-- restore the BMC-0424 deadlock.
-- name: LockMDMEnrolmentQueuePosition :one
SELECT id
FROM mdm_enrolments
WHERE id = sqlc.arg(enrolment_id) AND enabled AND NOT checked_out
FOR NO KEY UPDATE;

-- The caller holds this row while recording one result, which makes a replay
-- idempotent on (enrolment, CommandUUID) and prevents cross-channel updates.
-- name: LockMDMCommandResultForEnrolment :one
SELECT queue_entry.id AS queue_id, queue_entry.enrolment_id, command.id AS command_id,
       queue_entry.state, command.request_type, command.expires_at,
       enrolment.device_channel_id, enrolment.user_channel_id
FROM mdm_enrolment_queue AS queue_entry
JOIN mdm_commands AS command ON command.id = queue_entry.command_id
JOIN mdm_enrolments AS enrolment ON enrolment.id = queue_entry.enrolment_id
WHERE queue_entry.enrolment_id = sqlc.arg(enrolment_id)
  AND command.command_uuid = sqlc.arg(command_uuid)
FOR UPDATE OF queue_entry;

-- Only the authenticated device-channel DeviceInformation result owns these
-- profile validation inputs. Other identity and escrow facts remain untouched.
-- name: RecordMDMDeviceInformationTarget :exec
UPDATE mdm_devices
SET platform = sqlc.narg(platform),
    model_family = sqlc.narg(model_family),
    operating_system = sqlc.narg(operating_system),
    os_version = sqlc.narg(os_version),
    model_identifier = sqlc.narg(model_identifier),
    updated_at = sqlc.arg(updated_at)
WHERE device_channel_id = sqlc.arg(device_channel_id);

-- Writers resolve absence, replacement and explicit clearing under the physical row lock.
-- name: RecordMDMAuthenticateTarget :exec
UPDATE mdm_devices SET
    platform = sqlc.narg(platform),
    model_family = sqlc.narg(model_family),
    model_identifier = sqlc.narg(model_identifier),
    operating_system = sqlc.narg(operating_system),
    os_version = sqlc.narg(os_version),
    updated_at = sqlc.arg(updated_at)
WHERE device_channel_id = sqlc.arg(device_channel_id);

-- Applied device-channel model facts can invalidate stale classification.
-- name: RecordMDMDDMModelTarget :exec
UPDATE mdm_devices SET platform=sqlc.narg(platform), model_family=sqlc.narg(model_family),
    model_identifier=sqlc.narg(model_identifier),
    os_version=sqlc.narg(os_version), updated_at=sqlc.arg(updated_at)
WHERE device_channel_id=sqlc.arg(device_channel_id);

-- A device-channel DeviceInformation response that reports IsAppleSilicon as a
-- boolean is the only writer of mdm_devices.apple_silicon; the caller skips an
-- absent or non-boolean value so the stored fact stays unchanged.
-- name: RecordMDMDeviceInformationAppleSilicon :exec
UPDATE mdm_devices
SET apple_silicon = sqlc.arg(apple_silicon), updated_at = sqlc.arg(updated_at)
WHERE device_channel_id = sqlc.arg(device_channel_id)
  AND apple_silicon IS DISTINCT FROM sqlc.arg(apple_silicon);

-- A valid device-channel DeviceInformation response is authoritative for the
-- supervision state shared by every enrolment on that device channel.
-- name: RecordMDMDeviceInformationSupervision :exec
UPDATE mdm_enrolments
SET supervised = sqlc.arg(supervised)
WHERE device_channel_id = sqlc.arg(device_channel_id);

-- name: ClearMDMQueueForAuthenticate :execrows
DELETE FROM mdm_enrolment_queue AS queue_entry
USING mdm_enrolments AS enrolment
WHERE queue_entry.enrolment_id = enrolment.id
  AND enrolment.device_channel_id = sqlc.arg(device_channel_id);

-- Check-in messages carry only a subset of device facts. These narrow writes
-- never null a fact learned from a richer message or another channel.
-- name: EnsureMDMDevice :exec
INSERT INTO mdm_devices (device_channel_id)
VALUES (sqlc.arg(device_channel_id))
ON CONFLICT (device_channel_id) DO NOTHING;

-- name: RecordMDMAuthenticateSerial :exec
INSERT INTO mdm_devices (device_channel_id, serial_number)
VALUES (sqlc.arg(device_channel_id), sqlc.narg(serial_number))
ON CONFLICT (device_channel_id) DO UPDATE SET
    serial_number = COALESCE(EXCLUDED.serial_number, mdm_devices.serial_number),
    updated_at = sqlc.arg(updated_at);

-- name: DeleteMDMBootstrapEscrowForAuthenticate :execrows
DELETE FROM mdm_device_escrow
WHERE device_channel_id = sqlc.arg(device_channel_id) AND token_kind = 'bootstrap';

-- An UnlockToken belongs to the enrolment epoch whose TokenUpdate sent it. An
-- epoch-starting Authenticate removes it with the generation rotation, so
-- ClearPasscode can only ever be built from the current epoch's token.
-- name: DeleteMDMUnlockEscrowForAuthenticate :execrows
DELETE FROM mdm_device_escrow
WHERE device_channel_id = sqlc.arg(device_channel_id) AND token_kind = 'unlock';

-- Exact signer proofs are evaluated after the transaction-entry prefix and
-- again at commit, using wall clock time, never transaction-start time.
-- name: GetMDMCheckOutSigner :one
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
 AND association.certificate_sha256=sqlc.arg(certificate_sha256)::bytea
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=enrolment.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING(challenge_sha256) WHERE issued.certificate_sha256=association.certificate_sha256)
 AND (NOT sqlc.arg(require_issued_identity)::boolean OR (identity.certificate_sha256 IS NOT NULL AND EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued WHERE issued.certificate_sha256=identity.certificate_sha256)))
 AND (identity.certificate_sha256 IS NULL OR (identity.certificate_der=sqlc.arg(certificate_der)::bytea AND identity.certificate_sha256=sha256(sqlc.arg(certificate_der)::bytea) AND identity.device_channel_id=enrolment.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()));

-- name: DisableMDMEnrolmentForCheckOut :execrows
UPDATE mdm_enrolments enrolment
SET enabled=false, checked_out=true, token_update_tally=0,
 topic=NULL, push_magic=NULL, token_hex=NULL, updated_at=sqlc.arg(updated_at)
FROM mdm_certificate_auth_associations association
LEFT JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
WHERE enrolment.id=sqlc.arg(enrolment_id)
 AND enrolment.normalised_id=sqlc.arg(normalised_id)
 AND enrolment.device_channel_id=sqlc.arg(device_channel_id)
 AND association.device_channel_id=enrolment.device_channel_id
 AND enrolment.user_channel_id IS NOT DISTINCT FROM sqlc.narg(user_channel_id)::text
 AND enrolment.enrolment_type=sqlc.arg(enrolment_type)
 AND enrolment.enabled AND NOT enrolment.checked_out
 AND association.certificate_sha256=sqlc.arg(certificate_sha256)::bytea
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=enrolment.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING(challenge_sha256) WHERE issued.certificate_sha256=association.certificate_sha256)
 AND (NOT sqlc.arg(require_issued_identity)::boolean OR (identity.certificate_sha256 IS NOT NULL AND EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued WHERE issued.certificate_sha256=identity.certificate_sha256)))
 AND (identity.certificate_sha256 IS NULL OR (identity.certificate_der=sqlc.arg(certificate_der)::bytea AND identity.certificate_sha256=sha256(sqlc.arg(certificate_der)::bytea) AND identity.device_channel_id=enrolment.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()));

-- name: GetMDMCheckOutSignerAfterMutation :one
SELECT enrolment.id
FROM mdm_enrolments enrolment
JOIN mdm_certificate_auth_associations association USING(device_channel_id)
LEFT JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
WHERE enrolment.id=sqlc.arg(enrolment_id)
 AND enrolment.normalised_id=sqlc.arg(normalised_id)
 AND enrolment.device_channel_id=sqlc.arg(device_channel_id)
 AND enrolment.user_channel_id IS NOT DISTINCT FROM sqlc.narg(user_channel_id)::text
 AND enrolment.enrolment_type=sqlc.arg(enrolment_type)
 AND NOT enrolment.enabled AND enrolment.checked_out AND enrolment.token_update_tally=0
 AND enrolment.topic IS NULL AND enrolment.push_magic IS NULL AND enrolment.token_hex IS NULL
 AND association.certificate_sha256=sqlc.arg(certificate_sha256)::bytea
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=enrolment.device_channel_id)
 AND NOT EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING(challenge_sha256) WHERE issued.certificate_sha256=association.certificate_sha256)
 AND (NOT sqlc.arg(require_issued_identity)::boolean OR (identity.certificate_sha256 IS NOT NULL AND EXISTS(SELECT 1 FROM mdm_issued_profile_identities issued WHERE issued.certificate_sha256=identity.certificate_sha256)))
 AND (identity.certificate_sha256 IS NULL OR (identity.certificate_der=sqlc.arg(certificate_der)::bytea AND identity.certificate_sha256=sha256(sqlc.arg(certificate_der)::bytea) AND identity.device_channel_id=enrolment.device_channel_id AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()));

-- name: GetMDMEnrolmentForCertificate :one
SELECT enrolment.id
FROM mdm_enrolments AS enrolment
JOIN mdm_certificate_auth_associations AS association
  ON association.device_channel_id = enrolment.device_channel_id
WHERE enrolment.normalised_id = sqlc.arg(normalised_id)
  AND enrolment.enabled
  AND association.certificate_sha256 = sqlc.arg(certificate_sha256)
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = enrolment.device_channel_id)
  AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = association.certificate_sha256)
  AND NOT EXISTS (SELECT 1 FROM mdm_scep_identities revoked WHERE revoked.certificate_sha256 = association.certificate_sha256 AND revoked.revoked_at IS NOT NULL)
LIMIT 1;

-- name: GetMDMBootstrapEscrow :one
SELECT id, dek_generation, aad_version, nonce, ciphertext, tag
FROM mdm_device_escrow
WHERE mdm_device_escrow.device_channel_id = sqlc.arg(device_channel_id) AND token_kind = 'bootstrap'
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = mdm_device_escrow.device_channel_id);

-- The caller holds this row in its transaction while it writes sent_at and
-- attempts, preserving one in-flight command per enrolment connection. An
-- in-flight entry is offered again first; among queued entries, priority
-- request types (command.priorityRequestTypes) lead, then queue position; an
-- EnableLostMode behind a live DisableLostMode keeps its position. The same
-- ordering is in clearDeferredHeadWakeSQL.
-- name: LockNextMDMCommandForEnrolment :one
SELECT queue_entry.id AS queue_id,
       queue_entry.enrolment_id,
       queue_entry.state,
       queue_entry.attempts,
       command.id AS command_id,
       command.command_uuid,
       command.request_type,
       command.raw_payload,
       command.expires_at
FROM mdm_enrolment_queue AS queue_entry
JOIN mdm_commands AS command ON command.id = queue_entry.command_id
WHERE queue_entry.enrolment_id = sqlc.arg(enrolment_id)
  AND queue_entry.state IN ('queued', 'in_flight')
  AND command.expires_at > sqlc.arg(now)
ORDER BY (queue_entry.state = 'in_flight') DESC,
  (
      command.request_type = ANY(sqlc.arg(priority_request_types)::text[])
      AND NOT (
          command.request_type = 'EnableLostMode'
          AND EXISTS (
              SELECT 1
              FROM mdm_enrolment_queue AS earlier
              JOIN mdm_commands AS earlier_command ON earlier_command.id = earlier.command_id
              WHERE earlier.enrolment_id = queue_entry.enrolment_id
                AND earlier.queue_position < queue_entry.queue_position
                AND earlier.state IN ('queued', 'in_flight')
                AND earlier_command.expires_at > sqlc.arg(now)
                AND earlier_command.request_type = 'DisableLostMode'
          )
      )
  ) DESC,
  queue_entry.queue_position
LIMIT 1
FOR UPDATE OF queue_entry;

-- name: MarkMDMCommandSent :execrows
UPDATE mdm_enrolment_queue AS queue_entry
SET state = 'in_flight', sent_at = sqlc.arg(sent_at), attempts = attempts + 1, updated_at = sqlc.arg(updated_at)
FROM mdm_commands AS command
WHERE queue_entry.id = sqlc.arg(queue_id)
  AND command.id = queue_entry.command_id
  AND queue_entry.state = 'queued'
  AND command.expires_at > sqlc.arg(sent_at)
  AND NOT EXISTS (
      SELECT 1
      FROM mdm_enrolment_queue AS other
      WHERE other.enrolment_id = queue_entry.enrolment_id
        AND other.state = 'in_flight'
  );

-- name: RequeueMDMCommandNotNow :execrows
UPDATE mdm_enrolment_queue AS queue_entry
SET state = 'queued', updated_at = sqlc.arg(updated_at)
FROM mdm_commands AS command
WHERE queue_entry.id = sqlc.arg(queue_id)
  AND command.id = queue_entry.command_id
  AND queue_entry.state = 'in_flight'
  AND command.expires_at > sqlc.arg(updated_at);

-- name: InsertMDMCommandResultHistory :execrows
INSERT INTO mdm_command_result_history (id, queue_id, status, raw_payload, received_at)
VALUES (sqlc.arg(id), sqlc.arg(queue_id), sqlc.arg(status), sqlc.arg(raw_payload), sqlc.arg(received_at))
ON CONFLICT (queue_id, status) DO NOTHING;

-- name: UpsertMDMCommandResult :exec
INSERT INTO mdm_command_results (queue_id, enrolment_id, command_id, status, raw_payload, received_at)
VALUES (sqlc.arg(queue_id), sqlc.arg(enrolment_id), sqlc.arg(command_id), sqlc.arg(status), sqlc.arg(raw_payload), sqlc.arg(received_at))
ON CONFLICT (queue_id) DO UPDATE SET
    status = EXCLUDED.status, raw_payload = EXCLUDED.raw_payload, received_at = EXCLUDED.received_at;

-- name: MarkMDMCommandTerminal :execrows
UPDATE mdm_enrolment_queue AS queue_entry
SET state = sqlc.arg(state), updated_at = sqlc.arg(updated_at)
FROM mdm_commands AS command
WHERE queue_entry.id = sqlc.arg(queue_id)
  AND command.id = queue_entry.command_id
  AND queue_entry.state IN ('queued', 'in_flight')
  AND command.expires_at > sqlc.arg(updated_at);

-- Expiry is a park plus an alarm in one statement. It never writes failed.
-- SKIP LOCKED avoids deadlocks with an active connect transaction that is
-- already handling or parking the same queue row inline.
-- Take the key share a replacement push needs without waiting behind a
-- retirement that holds the enrolment and needs these queue rows.
-- name: ParkExpiredMDMCommands :many
WITH target AS (
    SELECT queue_entry.id
    FROM mdm_enrolment_queue AS queue_entry
    JOIN mdm_commands AS command ON command.id = queue_entry.command_id
    JOIN mdm_enrolments AS enrolment ON enrolment.id = queue_entry.enrolment_id
    WHERE command.expires_at <= sqlc.arg(now)
      AND queue_entry.state IN ('queued', 'in_flight')
    ORDER BY queue_entry.id
    FOR UPDATE OF queue_entry SKIP LOCKED
    FOR KEY SHARE OF enrolment SKIP LOCKED
), parked AS (
    UPDATE mdm_enrolment_queue AS queue_entry
    SET state = 'parked', parked_at = sqlc.arg(now), park_reason = 'expired', updated_at = sqlc.arg(now)
    FROM target
    WHERE queue_entry.id = target.id
      AND queue_entry.state IN ('queued', 'in_flight')
    RETURNING queue_entry.id, queue_entry.enrolment_id, queue_entry.command_id, queue_entry.attempts
), alarms AS (
    INSERT INTO mdm_command_queue_alarms (queue_id, alarm_kind)
    SELECT parked.id, 'expired' FROM parked
    ON CONFLICT (queue_id, alarm_kind) DO NOTHING
)
SELECT parked.id, parked.enrolment_id, command.command_uuid, parked.attempts
FROM parked
JOIN mdm_commands AS command ON command.id = parked.command_id
ORDER BY parked.enrolment_id, parked.id;

-- Expiry for one enrolment runs inline inside reportAndNext so an expired
-- queued or in-flight entry is parked with its alarm before result handling
-- or next-command selection, even before the periodic sweeper runs.
-- name: ParkExpiredMDMCommandsForEnrolment :many
WITH target AS (
    SELECT queue_entry.id, queue_entry.state AS prior_state
    FROM mdm_enrolment_queue AS queue_entry
    JOIN mdm_commands AS command ON command.id = queue_entry.command_id
    WHERE queue_entry.enrolment_id = sqlc.arg(enrolment_id)
      AND command.expires_at <= sqlc.arg(now)
      AND queue_entry.state IN ('queued', 'in_flight')
    ORDER BY queue_entry.id
    FOR UPDATE OF queue_entry
), parked AS (
    UPDATE mdm_enrolment_queue AS queue_entry
    SET state = 'parked', parked_at = sqlc.arg(now), park_reason = 'expired', updated_at = sqlc.arg(now)
    FROM target
    WHERE queue_entry.id = target.id
      AND queue_entry.state IN ('queued', 'in_flight')
    RETURNING queue_entry.id
), alarms AS (
    INSERT INTO mdm_command_queue_alarms (queue_id, alarm_kind)
    SELECT parked.id, 'expired' FROM parked
    ON CONFLICT (queue_id, alarm_kind) DO NOTHING
)
SELECT parked.id AS queue_id, target.prior_state
FROM parked
JOIN target ON target.id = parked.id;

-- name: ListMDMEnrolmentsReadyForPush :many
SELECT enrolment.id, enrolment.topic, enrolment.push_magic, enrolment.token_hex
FROM mdm_enrolments AS enrolment
WHERE enrolment.enabled
  AND enrolment.topic = sqlc.arg(instance_topic)
  AND EXISTS (
      SELECT 1
      FROM mdm_enrolment_queue AS queue_entry
      WHERE queue_entry.enrolment_id = enrolment.id AND queue_entry.state = 'queued'
  );
