-- name: GetDeviceCustodianMutationReceipt :one
SELECT request_fingerprint, subject_id, recorded_at
FROM device_metadata_mutation_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest)
  AND action = 'custodian.assign';

-- name: GetDeviceNoteMutationReceipt :one
SELECT request_fingerprint, subject_id, recorded_at
FROM device_metadata_mutation_receipts
WHERE idempotency_digest = sqlc.arg(idempotency_digest)
  AND action = sqlc.arg(action);

-- name: LockActiveDeviceCustodian :one
SELECT id
FROM device_custodian_assignments
WHERE device_id = sqlc.arg(device_id) AND effective_until IS NULL
FOR UPDATE;

-- name: CloseActiveDeviceCustodian :execrows
UPDATE device_custodian_assignments
SET effective_until = sqlc.arg(effective_until)
WHERE id = sqlc.arg(id);

-- name: InsertDeviceCustodianAssignment :exec
INSERT INTO device_custodian_assignments (
    id, device_id, label, effective_from, assigned_by_user_id, recorded_at
) VALUES (
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(label), sqlc.arg(effective_from),
    sqlc.arg(assigned_by_user_id), sqlc.arg(recorded_at)
);

-- name: ListDeviceCustodianAssignments :many
SELECT id, label, effective_from, effective_until, assigned_by_user_id, recorded_at
FROM device_custodian_assignments
WHERE device_id = sqlc.arg(device_id)
  AND (sqlc.narg(cursor_effective_from)::timestamptz IS NULL
       OR (effective_from, id) < (sqlc.narg(cursor_effective_from)::timestamptz, sqlc.narg(cursor_id)::uuid))
ORDER BY effective_from DESC, id DESC
LIMIT sqlc.arg(result_limit);

-- name: LockDeviceOperatorNoteEntry :one
SELECT id, device_id, created_by_user_id, created_at, current_revision_number,
       redacted_at, redacted_by_user_id
FROM device_operator_note_entries
WHERE id = sqlc.arg(id) AND device_id = sqlc.arg(device_id)
FOR UPDATE;

-- name: InsertDeviceOperatorNoteEntry :exec
INSERT INTO device_operator_note_entries (
    id, device_id, created_by_user_id, created_at, current_revision_number
) VALUES (
    sqlc.arg(id), sqlc.arg(device_id), sqlc.arg(created_by_user_id),
    sqlc.arg(created_at), sqlc.arg(current_revision_number)
);

-- name: InsertDeviceOperatorNoteRevision :exec
INSERT INTO device_operator_note_revisions (
    id, entry_id, revision_number, action, body, acted_by_user_id, acted_at
) VALUES (
    sqlc.arg(id), sqlc.arg(entry_id), sqlc.arg(revision_number), sqlc.arg(action),
    sqlc.narg(body), sqlc.arg(acted_by_user_id), sqlc.arg(acted_at)
);

-- name: AdvanceDeviceOperatorNoteRevision :execrows
UPDATE device_operator_note_entries
SET current_revision_number = sqlc.arg(current_revision_number)
WHERE id = sqlc.arg(id) AND redacted_at IS NULL;

-- name: RedactDeviceOperatorNoteEntry :execrows
UPDATE device_operator_note_entries
SET redacted_at = sqlc.arg(redacted_at), redacted_by_user_id = sqlc.arg(redacted_by_user_id)
WHERE id = sqlc.arg(id) AND redacted_at IS NULL;

-- name: ClearDeviceOperatorNoteBodies :execrows
UPDATE device_operator_note_revisions
SET body = NULL
WHERE entry_id = sqlc.arg(entry_id) AND body IS NOT NULL;

-- name: ListDeviceOperatorNotes :many
SELECT entry.id, entry.created_by_user_id, entry.created_at, entry.current_revision_number,
       entry.redacted_at, entry.redacted_by_user_id,
       revision.id AS revision_id, revision.action, revision.body, revision.acted_by_user_id, revision.acted_at
FROM device_operator_note_entries AS entry
JOIN device_operator_note_revisions AS revision
  ON revision.entry_id = entry.id AND revision.revision_number = entry.current_revision_number
WHERE entry.device_id = sqlc.arg(device_id)
  AND (sqlc.narg(search)::text IS NULL OR revision.body ILIKE '%' || sqlc.narg(search)::text || '%' ESCAPE E'\\')
  AND (sqlc.narg(cursor_created_at)::timestamptz IS NULL
       OR (entry.created_at, entry.id) < (sqlc.narg(cursor_created_at)::timestamptz, sqlc.narg(cursor_id)::uuid))
ORDER BY entry.created_at DESC, entry.id DESC
LIMIT sqlc.arg(result_limit);

-- name: InsertDeviceMetadataMutationReceipt :exec
INSERT INTO device_metadata_mutation_receipts (
    idempotency_digest, request_fingerprint, action, device_id, subject_id, actor_user_id, recorded_at
) VALUES (
    sqlc.arg(idempotency_digest), sqlc.arg(request_fingerprint), sqlc.arg(action),
    sqlc.arg(device_id), sqlc.arg(subject_id), sqlc.arg(actor_user_id), sqlc.arg(recorded_at)
);
