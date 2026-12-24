-- name: RecordMDMHostedPackageDelivery :exec
INSERT INTO mdm_hosted_package_deliveries (delivery_id) VALUES (sqlc.arg(delivery_id));

-- name: FindMDMHostedPackageDeliveryForCommand :one
SELECT d.id
FROM mdm_enterprise_application_deliveries d
JOIN mdm_hosted_package_deliveries h ON h.delivery_id = d.id
JOIN mdm_commands c ON c.command_uuid = d.command_uuid AND c.id = sqlc.arg(command_id)
JOIN mdm_enrolment_queue q ON q.command_id = c.id AND q.enrolment_id = d.enrolment_id AND q.id = sqlc.arg(queue_id)
WHERE d.command_uuid = sqlc.arg(command_uuid) AND d.enrolment_id = sqlc.arg(enrolment_id);

-- name: GetMDMHostedPackageDeliveryBinding :one
-- Exactly one issued lineage may justify this delivery. An unexpected second
-- lineage is not an alternative source of authority. The joins require both
-- app fields. Keep the non-null projection for this app-only reader.
SELECT d.enrolment_id, d.package_sha256 AS package_digest, d.package_size,
       coalesce(d.bundle_identifier, '') AS bundle_identifier, coalesce(d.expected_version, '') AS expected_version,
       v.item_id, v.id AS revision_id,
       a.authentication_generation AS assignment_generation,
       f.authentication_generation AS self_service_generation,
       device.authentication_generation AS one_off_generation,
       r.id AS request_id, e.device_channel_id
FROM mdm_hosted_package_deliveries h
JOIN mdm_enterprise_application_deliveries d ON d.id = h.delivery_id
JOIN mdm_commands c ON c.command_uuid = d.command_uuid
    AND c.request_type = 'InstallEnterpriseApplication' AND c.raw_payload = sqlc.arg(hosted_command_body)
JOIN mdm_enrolment_queue q ON q.command_id = c.id AND q.enrolment_id = d.enrolment_id
    AND q.state IN ('queued', 'in_flight', 'acknowledged')
JOIN mdm_enrolments e ON e.id = d.enrolment_id
LEFT JOIN mdm_package_catalogue_delivery_attempts a ON a.delivery_id = d.id
LEFT JOIN mdm_self_service_fulfilments f ON f.delivery_id = d.id
LEFT JOIN mdm_self_service_requests r ON r.id = f.request_id
LEFT JOIN mdm_devices device ON device.device_channel_id = e.device_channel_id
    AND a.delivery_id IS NULL AND f.delivery_id IS NULL
JOIN mdm_package_catalogue_revisions v ON v.approved_at IS NOT NULL
    AND v.source_url IS NULL AND v.package_sha256 = d.package_sha256 AND v.package_size = d.package_size
    AND v.target_version = d.expected_version
JOIN mdm_package_catalogue_items i ON i.id = v.item_id AND i.target_bundle_identifier = d.bundle_identifier
WHERE h.delivery_id = sqlc.arg(delivery_id) AND d.definition_delivery_id IS NULL
  AND ((a.delivery_id IS NOT NULL AND a.enrolment_id = d.enrolment_id AND f.delivery_id IS NULL
          AND v.item_id = a.item_id AND v.id = a.revision_id)
    OR (a.delivery_id IS NULL AND r.enrolment_id = d.enrolment_id AND v.item_id = r.item_id AND v.id = r.revision_id)
    OR (a.delivery_id IS NULL AND f.delivery_id IS NULL
        AND (d.requested_by_session_id IS NOT NULL OR d.requested_by_agent_use_id IS NOT NULL
            OR EXISTS (SELECT 1 FROM mdm_package_catalogue_mac_requests m WHERE m.id = d.id AND m.kind = 'install'
                AND m.self_service_request_id IS NULL AND m.enrolment_id = d.enrolment_id AND m.item_id = v.item_id AND m.revision_id = v.id))
        AND device.authentication_generation IS NOT NULL
        AND right(d.package_url, length(sqlc.arg(one_off_locator_prefix)::text || v.id::text || '/' || device.authentication_generation::text || '/package'))
            = (sqlc.arg(one_off_locator_prefix)::text || v.id::text || '/' || device.authentication_generation::text || '/package') COLLATE "C"));

-- name: GetMDMHostedSelfServiceRequest :one
SELECT offer_id, device_id, approval, decision
FROM mdm_self_service_requests WHERE id = sqlc.arg(request_id);

-- name: HasMDMHostedPackageAssignment :one
SELECT EXISTS (
    SELECT 1 FROM mdm_package_catalogue_assignments a
    WHERE a.item_id = sqlc.arg(item_id) AND a.id = ANY(sqlc.arg(assignments)::uuid[])
      AND a.withdrawn_at IS NULL
      AND (a.revision_id = sqlc.arg(revision_id) OR (a.version_policy = 'follow-approved'
       AND EXISTS (SELECT 1 FROM mdm_package_catalogue_promotions p
                   WHERE p.item_id = a.item_id AND p.revision_id = sqlc.arg(revision_id))))
);
