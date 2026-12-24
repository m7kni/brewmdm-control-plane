-- name: InsertPreauthorizedEnrollmentAuthorization :one
INSERT INTO preauthorized_enrollment_authorizations (
    id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
    minted_by_user_id, minted_by_session_id, platform, device_identity_custody, endpoint_update_variant, placement,
    target_group_id, expires_at, maximum_uses, created_at
) VALUES (
    sqlc.arg(id), sqlc.arg(mint_batch_id), sqlc.arg(instance_id), sqlc.arg(lookup_key_version), sqlc.arg(lookup_mac),
    sqlc.arg(minted_by_user_id), sqlc.arg(minted_by_session_id), sqlc.arg(platform), sqlc.arg(device_identity_custody), sqlc.arg(endpoint_update_variant), sqlc.narg(placement),
    sqlc.arg(target_group_id), sqlc.arg(expires_at), sqlc.arg(maximum_uses), sqlc.arg(created_at)
)
RETURNING id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
          minted_by_user_id, minted_by_session_id, platform, device_identity_custody,
          endpoint_update_variant, placement, target_group_id, expires_at, generation,
          maximum_uses, use_count, state, bound_device_key_fingerprint, bound_at,
          reserved_at, consumed_at, revoked_at, revoked_by_user_id, expired_at, created_at, user_sign_in_id, agent_use_id, managed_delivery_id, repair_of, repair_key_fingerprint;

-- name: LockGroupedPreauthorizedEnrollmentAuthorization :one
SELECT id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
       minted_by_user_id, minted_by_session_id, platform, device_identity_custody,
       endpoint_update_variant, placement, target_group_id, expires_at, generation,
       maximum_uses, use_count, state, bound_device_key_fingerprint, bound_at,
       reserved_at, consumed_at, revoked_at, revoked_by_user_id, expired_at, created_at, user_sign_in_id, agent_use_id, managed_delivery_id, repair_of, repair_key_fingerprint
FROM preauthorized_enrollment_authorizations
WHERE id = sqlc.arg(id) AND target_group_id IS NOT NULL
FOR UPDATE;

-- name: GetPreauthorizedEnrollmentAuthorization :one
SELECT id, mint_batch_id, instance_id, lookup_key_version, lookup_mac,
       minted_by_user_id, minted_by_session_id, platform, device_identity_custody,
       endpoint_update_variant, placement, target_group_id, expires_at, generation,
       maximum_uses, use_count, state, bound_device_key_fingerprint, bound_at,
       reserved_at, consumed_at, revoked_at, revoked_by_user_id, expired_at, created_at, user_sign_in_id, agent_use_id, managed_delivery_id, repair_of, repair_key_fingerprint
FROM preauthorized_enrollment_authorizations
WHERE id = sqlc.arg(id);

-- name: ListPreauthorizedEnrollmentAuthorizations :many
WITH page AS (
    SELECT preauthorization.*
    FROM preauthorized_enrollment_authorizations AS preauthorization
    WHERE preauthorization.target_group_id IS NOT NULL
      AND (sqlc.narg(state)::text IS NULL OR preauthorization.state = sqlc.narg(state)::text)
      AND (sqlc.narg(target_group_id)::uuid IS NULL OR preauthorization.target_group_id = sqlc.narg(target_group_id)::uuid)
      AND (sqlc.narg(after_created_at)::timestamptz IS NULL
           OR (preauthorization.created_at, preauthorization.id) < (sqlc.narg(after_created_at)::timestamptz, sqlc.narg(after_id)::uuid))
    ORDER BY preauthorization.created_at DESC, preauthorization.id DESC
    LIMIT sqlc.arg(page_limit)
)
SELECT page.id, page.mint_batch_id, page.instance_id, page.lookup_key_version, page.lookup_mac,
       page.minted_by_user_id, page.minted_by_session_id, page.platform, page.device_identity_custody,
       page.endpoint_update_variant, page.placement, page.target_group_id,
       target_group.name AS target_group_name, page.expires_at, page.generation, page.maximum_uses,
       page.use_count, page.state, page.bound_device_key_fingerprint, page.bound_at, page.reserved_at,
       page.consumed_at, page.revoked_at, page.revoked_by_user_id, page.expired_at, page.created_at,
       batch.batch_size
FROM page
JOIN device_groups AS target_group ON target_group.id = page.target_group_id
CROSS JOIN LATERAL (
    SELECT count(*)::bigint AS batch_size
    FROM preauthorized_enrollment_authorizations AS sibling
    WHERE sibling.mint_batch_id = page.mint_batch_id
) AS batch
ORDER BY page.created_at DESC, page.id DESC;

-- name: CountPreauthorizedEnrollmentAuthorizations :one
SELECT count(*)::bigint
FROM preauthorized_enrollment_authorizations
WHERE target_group_id IS NOT NULL
  AND (sqlc.narg(state)::text IS NULL OR state = sqlc.narg(state)::text)
  AND (sqlc.narg(target_group_id)::uuid IS NULL OR target_group_id = sqlc.narg(target_group_id)::uuid);

-- name: RevokePreauthorizedEnrollmentAuthorization :one
UPDATE preauthorized_enrollment_authorizations
SET state = 'revoked', revoked_at = sqlc.arg(revoked_at),
    revoked_by_user_id = sqlc.arg(revoked_by_user_id), generation = generation + 1
WHERE id = sqlc.arg(id) AND state IN ('active', 'reserved')
RETURNING id, state, generation, revoked_at, use_count;
