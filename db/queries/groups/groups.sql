-- name: LockDeviceGroup :one
SELECT current_revision
FROM device_groups
WHERE id = $1
FOR UPDATE;

-- name: ListDeviceGroups :many
SELECT id, name, description, current_revision, created_at, updated_at
FROM device_groups
WHERE position(lower($1) in lower(name)) > 0
ORDER BY lower(name), id
LIMIT $2;

-- name: LoadDeviceGroupRevision :one
SELECT group_id, revision, name_snapshot, description_snapshot,
       membership_digest, created_by_user_id, created_at
FROM device_group_revisions
WHERE group_id = $1 AND revision = $2;

-- name: ListDeviceGroupRevisionMembership :many
SELECT endpoint_id
FROM device_group_memberships
WHERE group_id = $1 AND revision = $2
ORDER BY endpoint_id;

-- name: LoadDeviceGroupMutationReceipt :one
SELECT request_fingerprint, action, group_id, revision, created_at
FROM device_group_mutation_receipts
WHERE idempotency_digest = $1;
