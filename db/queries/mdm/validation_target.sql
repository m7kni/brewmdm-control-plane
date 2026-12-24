-- The common prefix locks physical rows before all sibling enrollments.
-- name: LockMDMEnrolmentTargetForUpdate :one
SELECT enrolment.id
FROM mdm_enrolments enrolment
WHERE enrolment.id=sqlc.arg(enrolment_id)
FOR UPDATE OF enrolment;

-- Physical evidence is read only after acquiring its row lock, including
-- Authenticate before an enrolment exists. Authorization remains with the caller.
-- name: GetMDMPhysicalTargetForUpdate :one
SELECT platform, model_family, model_identifier, operating_system, os_version
FROM mdm_devices
WHERE device_channel_id=sqlc.arg(device_channel_id)
FOR UPDATE;

-- Lifecycle authorization is deliberately the caller's responsibility.
-- name: GetMDMValidationTarget :one
SELECT COALESCE(target.operating_system,'') AS operating_system,
       COALESCE(target.os_version,'') AS os_version, target.channel, target.enrollment, target.scope, target.platform, target.model_family,
       target.supervision_known, target.supervised, target.ade, target.shared_ipad,
       COALESCE((
           SELECT build.value #>> '{}'::text[]
           FROM mdm_device_os_observations observation
           JOIN mdm_declaration_status_reports report ON report.id=observation.source_id
           JOIN mdm_enrolments system_enrolment ON system_enrolment.id=report.enrolment_id
           JOIN mdm_declaration_status_facts build ON build.enrolment_id=system_enrolment.id AND build.report_id=report.id
           JOIN mdm_devices device ON device.device_channel_id=observation.device_channel_id
           WHERE target.platform IN ('ios','macos','visionos') AND target.os_version IN ('27.3','27.3.0')
             AND observation.device_channel_id=target.device_channel_id AND observation.os_version=target.os_version
             AND observation.source_kind='ddm_status'
             AND observation.authentication_generation=device.authentication_generation
             AND EXISTS (
                 SELECT 1 FROM mdm_declaration_status_reports generation_report
                 JOIN mdm_enrolments generation_enrolment ON generation_enrolment.id=generation_report.enrolment_id
                 JOIN mdm_devices generation_device ON generation_device.device_channel_id=generation_enrolment.device_channel_id
                 WHERE generation_report.id=build.report_id AND generation_report.enrolment_id=build.enrolment_id
                 AND generation_device.authentication_generation IS NOT NULL
                 AND generation_report.authentication_generation=generation_device.authentication_generation)
             AND system_enrolment.device_channel_id=target.device_channel_id
             AND system_enrolment.user_channel_id IS NULL AND system_enrolment.enabled AND NOT system_enrolment.checked_out
             AND build.path='device.operating-system.build-version' AND jsonb_typeof(build.value)='string'
       ), '')::text AS build_version
FROM mdm_enrolment_validation_target target
WHERE target.enrolment_id=sqlc.arg(enrolment_id);
