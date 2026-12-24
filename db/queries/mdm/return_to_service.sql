-- name: GetMDMReturnToServiceSigner :one
SELECT enrolment.id, COALESCE(target.operating_system,'')::text AS operating_system, COALESCE(target.os_version,'')::text AS os_version, target.platform, target.model_family,
       target.supervision_known, target.supervised, target.ade, target.shared_ipad,
       target.channel, target.enrollment, target.scope
FROM mdm_enrolments enrolment
JOIN mdm_enrolment_validation_target target ON target.enrolment_id=enrolment.id
JOIN mdm_certificate_auth_associations association ON association.device_channel_id=enrolment.device_channel_id
JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
WHERE enrolment.normalised_id=sqlc.arg(device_channel_id) AND enrolment.device_channel_id=sqlc.arg(device_channel_id)
  AND enrolment.user_channel_id IS NULL AND enrolment.enabled AND NOT enrolment.checked_out
  AND association.certificate_sha256=sqlc.arg(certificate_sha256)::bytea
  AND identity.device_channel_id=enrolment.device_channel_id
  AND identity.certificate_der=sqlc.arg(certificate_der)::bytea
  AND identity.certificate_sha256=sha256(sqlc.arg(certificate_der)::bytea)
  AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=enrolment.device_channel_id)
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256);

-- name: GetMDMReturnToServicePlanForUpdate :one
SELECT * FROM mdm_return_to_service_plans
WHERE enrolment_id=sqlc.arg(enrolment_id) AND device_channel_id=sqlc.arg(device_channel_id)
ORDER BY (state='approved') DESC,approved_at DESC,id DESC LIMIT 1 FOR UPDATE;

-- name: GetMDMReturnToServiceWiFi :one
SELECT * FROM mdm_return_to_service_wifi WHERE plan_id=sqlc.arg(plan_id);

-- name: DeleteMDMReturnToServiceWiFi :exec
DELETE FROM mdm_return_to_service_wifi WHERE plan_id=sqlc.arg(plan_id);

-- name: ConsumeMDMReturnToServicePlan :one
UPDATE mdm_return_to_service_plans plan
SET state='consumed', terminal_at=clock_timestamp(), consumed_body_sha256=sqlc.arg(body_sha256)
WHERE plan.id=sqlc.arg(plan_id) AND plan.enrolment_id=sqlc.arg(enrolment_id)
  AND plan.device_channel_id=sqlc.arg(device_channel_id)
  AND plan.approved_certificate_sha256=sqlc.arg(certificate_sha256)::bytea
  AND plan.state='approved' AND plan.approved_at<=clock_timestamp() AND plan.expires_at>clock_timestamp()
  AND EXISTS (
    SELECT 1 FROM mdm_enrolments enrolment
    JOIN mdm_certificate_auth_associations association ON association.device_channel_id=enrolment.device_channel_id
    JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
    JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
    WHERE enrolment.id=plan.enrolment_id AND enrolment.device_channel_id=plan.device_channel_id
      AND enrolment.enabled AND NOT enrolment.checked_out AND enrolment.user_channel_id IS NULL
      AND association.certificate_sha256=sqlc.arg(certificate_sha256)::bytea
      AND identity.device_channel_id=plan.device_channel_id
      AND identity.certificate_der=sqlc.arg(certificate_der)::bytea
      AND identity.certificate_sha256=sha256(sqlc.arg(certificate_der)::bytea)
      AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
      AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=plan.device_channel_id)
      AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256)
  )
RETURNING terminal_at;

-- name: ExpireMDMReturnToServicePlan :one
UPDATE mdm_return_to_service_plans SET state='expired',terminal_at=clock_timestamp()
WHERE id=sqlc.arg(plan_id) AND state='approved' AND expires_at<=clock_timestamp()
RETURNING terminal_at;

-- name: VoidMDMReturnToServicePlansForAuthenticate :many
UPDATE mdm_return_to_service_plans SET state='voided',terminal_at=clock_timestamp()
WHERE device_channel_id=sqlc.arg(device_channel_id) AND state='approved'
RETURNING id,enrolment_id,terminal_at;

-- name: InsertMDMReturnToServiceAudit :one
-- actor_device_id references agent endpoints, not MDM enrolments. The exact
-- MDM actor namespace and UUID are carried by actorKind and subject_id instead.
INSERT INTO audit_events(event_type,subject_id,occurred_at,data)
VALUES(sqlc.arg(event_type),sqlc.arg(enrolment_id),clock_timestamp(),sqlc.arg(data)::jsonb)
RETURNING id,occurred_at;

-- name: GetMDMReturnToServiceClock :one
SELECT clock_timestamp()::timestamptz AS now;
