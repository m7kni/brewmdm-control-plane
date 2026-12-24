-- name: LockMDMCatalogueSweepCheckpoint :one
-- Take this before any target lock. Advance in the same transaction as the
-- processed work. A non-sweep/event transaction must not touch this row.
SELECT round_id, upper_item_id, upper_enrolment_id, last_item_id, last_enrolment_id
FROM mdm_package_catalogue_sweep_checkpoint WHERE singleton FOR UPDATE;

-- name: BeginMDMCatalogueSweepRound :execrows
-- The caller sets finite high-water keys on an idle checkpoint under its lock.
UPDATE mdm_package_catalogue_sweep_checkpoint
SET round_id = sqlc.arg(round_id)::uuid,
    upper_item_id = sqlc.arg(upper_item_id)::uuid,
    upper_enrolment_id = sqlc.arg(upper_enrolment_id)::uuid
WHERE singleton AND round_id IS NULL;

-- name: AdvanceMDMCatalogueSweepCheckpoint :execrows
-- A stale or out-of-range position changes no rows. The caller uses a bounded
-- indexed seek from the last visited key, not an offset or a saved assignment.
UPDATE mdm_package_catalogue_sweep_checkpoint
SET last_item_id = sqlc.arg(next_item_id)::uuid,
    last_enrolment_id = sqlc.arg(next_enrolment_id)::uuid
WHERE singleton AND round_id = sqlc.arg(round_id)::uuid
  AND last_item_id IS NOT DISTINCT FROM sqlc.narg(previous_item_id)::uuid
  AND last_enrolment_id IS NOT DISTINCT FROM sqlc.narg(previous_enrolment_id)::uuid
  AND (last_item_id IS NULL OR (sqlc.arg(next_item_id)::uuid, sqlc.arg(next_enrolment_id)::uuid) > (last_item_id, last_enrolment_id))
  AND sqlc.arg(next_item_id)::uuid <= upper_item_id
  AND sqlc.arg(next_enrolment_id)::uuid <= upper_enrolment_id;

-- name: FinishMDMCatalogueSweepRound :execrows
-- Call only after the bounded seek exhausts the range. A new round has a new
-- identity, so a deferred writer cannot advance it with an old position.
UPDATE mdm_package_catalogue_sweep_checkpoint
SET round_id = NULL, upper_item_id = NULL, upper_enrolment_id = NULL,
    last_item_id = NULL, last_enrolment_id = NULL
WHERE singleton AND round_id = sqlc.arg(round_id)::uuid
  AND last_item_id IS NOT DISTINCT FROM sqlc.narg(previous_item_id)::uuid
  AND last_enrolment_id IS NOT DISTINCT FROM sqlc.narg(previous_enrolment_id)::uuid;
