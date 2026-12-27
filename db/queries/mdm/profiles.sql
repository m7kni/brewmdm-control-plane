-- name: CreateMDMProfile :exec
INSERT INTO mdm_profiles (
    id, profile_identifier, profile_uuid, display_name, raw_profile, raw_sha256, payload_types, source
) VALUES (
    sqlc.arg(id), sqlc.arg(profile_identifier), sqlc.arg(profile_uuid), sqlc.arg(display_name),
    sqlc.arg(raw_profile), sqlc.arg(raw_sha256), sqlc.arg(payload_types), sqlc.arg(source)
);

-- name: GetMDMProfile :one
SELECT id, profile_identifier, profile_uuid, display_name, raw_profile, raw_sha256, payload_types, source, created_at
FROM mdm_profiles
WHERE id = sqlc.arg(id);

-- Exact byte equality is checked by the caller after this digest lookup. The
-- transaction holds an advisory lock on raw_sha256 before this query runs.
-- name: GetMDMProfileByRawSHA256 :one
SELECT id, profile_identifier, profile_uuid, display_name, raw_profile, raw_sha256, payload_types, source, created_at
FROM mdm_profiles
WHERE raw_sha256 = sqlc.arg(raw_sha256);

-- name: CreateMDMProfileDelivery :exec
INSERT INTO mdm_profile_deliveries (id, profile_id, enrolment_id, command_uuid, source, requested_at)
VALUES (sqlc.arg(id), sqlc.arg(profile_id), sqlc.arg(enrolment_id), sqlc.arg(command_uuid), 'raw_upload', sqlc.arg(requested_at));

-- name: ListMDMProfileDeliveriesForEnrolment :many
SELECT delivery.id, delivery.profile_id, profile.profile_identifier, profile.profile_uuid,
       profile.display_name, profile.payload_types, delivery.command_uuid, delivery.source,
       delivery.requested_at, queue_entry.state, queue_entry.sent_at, result.status, result.received_at,
       assignment.id AS assignment_id, assignment.generation, assignment.desired_route,
       assignment.transition_state, assignment.effective_profile_id, assignment.effective_route,
       assignment.profile_declaration_id, profile.source AS stored_source, command.request_type,
       apply_action.declaration_refusal
FROM mdm_profile_deliveries AS delivery
JOIN mdm_profiles AS profile ON profile.id = delivery.profile_id
LEFT JOIN mdm_profile_assignments AS assignment
  ON assignment.enrolment_id = delivery.enrolment_id
 AND assignment.profile_identifier = profile.profile_identifier
LEFT JOIN mdm_profile_route_actions AS apply_action
  ON apply_action.assignment_id = assignment.id AND apply_action.generation = assignment.generation
 AND apply_action.generation = delivery.assignment_generation AND apply_action.profile_id = delivery.profile_id
 AND apply_action.action = 'declarative_apply' AND assignment.transition_state = 'failed'
LEFT JOIN mdm_commands AS command ON command.command_uuid = delivery.command_uuid
LEFT JOIN mdm_enrolment_queue AS queue_entry
  ON queue_entry.command_id = command.id AND queue_entry.enrolment_id = delivery.enrolment_id
LEFT JOIN mdm_command_results AS result ON result.queue_id = queue_entry.id
WHERE delivery.enrolment_id = sqlc.arg(enrolment_id)
ORDER BY delivery.requested_at DESC, delivery.id DESC;

-- name: GetMDMProfileDeliveryTarget :one
SELECT enrolment_id AS id, COALESCE(target.operating_system,'') AS operating_system, COALESCE(target.os_version,'') AS os_version, channel, enrollment, scope,
       platform, model_family, supervision_known, supervised, ade, shared_ipad
FROM mdm_enrolment_validation_target target
WHERE enrolment_id = sqlc.arg(enrolment_id) AND enabled AND NOT checked_out;

-- name: GetMDMProfileDeliveryReceipt :one
SELECT receipt.idempotency_digest, receipt.request_fingerprint, receipt.delivery_id,
       delivery.profile_id, profile.profile_identifier, profile.profile_uuid,
       profile.display_name, profile.payload_types, delivery.command_uuid,
       delivery.source, delivery.requested_at
FROM mdm_profile_delivery_receipts AS receipt
JOIN mdm_profile_deliveries AS delivery ON delivery.id = receipt.delivery_id
JOIN mdm_profiles AS profile ON profile.id = delivery.profile_id
WHERE receipt.idempotency_digest = sqlc.arg(idempotency_digest);

-- name: CreateMDMProfileDeliveryReceipt :exec
INSERT INTO mdm_profile_delivery_receipts (
    idempotency_digest, request_fingerprint, delivery_id
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint), sqlc.arg(delivery_id)
);
