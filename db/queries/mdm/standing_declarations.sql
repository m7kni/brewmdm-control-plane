-- name: ListMDMStandingDeclarationClaims :many
-- One enrolment's current all-devices native claims beside the assignment rows
-- standing claims already own there. A declaration held by any other owner (a
-- direct, cohort or server row) reports held_elsewhere and is left alone:
-- device and group assignment take precedence over the fleet. Archiving keeps
-- delivered rows, as it does for every other owner, but adds none.
WITH target AS (
    SELECT enrolment.id, device.platform
    FROM mdm_enrolments AS enrolment
    JOIN mdm_devices AS device ON device.device_channel_id = enrolment.device_channel_id
    WHERE enrolment.id = sqlc.arg(enrolment_id)::uuid
      AND enrolment.enabled AND NOT enrolment.checked_out
      AND enrolment.user_channel_id IS NULL AND enrolment.enrolment_type = 'device'
), desired AS (
    SELECT DISTINCT ON (revision.declaration_id) revision.declaration_id, assignment.id AS assignment_id
    FROM target
    JOIN mdm_layer_assignments AS assignment
      ON assignment.authoring_kind = 'native-declaration' AND assignment.selector_kind = 'all-devices'
     AND (assignment.selector_platform IS NULL OR assignment.selector_platform = target.platform)
    JOIN mdm_layer_assignment_revisions AS claim
      ON claim.assignment_id = assignment.id AND claim.revision = assignment.current_revision AND claim.state = 'claim'
    JOIN mdm_declaration_revisions AS revision ON revision.id = claim.declaration_revision_id
    WHERE NOT mdm_profile_matches_excluded_group(target.id, ARRAY(
        SELECT exclusion.group_id FROM mdm_standing_profile_exclusions AS exclusion
        WHERE exclusion.assignment_id = assignment.id))
    ORDER BY revision.declaration_id, assignment.created_at, assignment.id
), owned AS (
    SELECT owned_row.declaration_id, owned_row.standing_assignment_id
    FROM mdm_declaration_assignments AS owned_row
    WHERE owned_row.enrolment_id = sqlc.arg(enrolment_id)::uuid AND owned_row.standing_assignment_id IS NOT NULL
)
SELECT COALESCE(desired.declaration_id, owned.declaration_id)::uuid AS declaration_id,
       desired.assignment_id AS desired_assignment_id,
       owned.standing_assignment_id AS owned_assignment_id,
       EXISTS (
           SELECT 1 FROM mdm_declarations AS archived
           WHERE archived.id = COALESCE(desired.declaration_id, owned.declaration_id) AND archived.archived_at IS NOT NULL
       )::boolean AS archived,
       EXISTS (
           SELECT 1 FROM mdm_declaration_assignments AS other
           WHERE other.enrolment_id = sqlc.arg(enrolment_id)::uuid
             AND other.declaration_id = COALESCE(desired.declaration_id, owned.declaration_id)
             AND other.standing_assignment_id IS NULL
       )::boolean AS held_elsewhere
FROM desired
FULL JOIN owned ON owned.declaration_id = desired.declaration_id
ORDER BY 1;

-- name: CreateMDMStandingDeclarationAssignment :execrows
INSERT INTO mdm_declaration_assignments (id, declaration_id, enrolment_id, standing_assignment_id)
VALUES (sqlc.arg(id), sqlc.arg(declaration_id), sqlc.arg(enrolment_id), sqlc.arg(standing_assignment_id))
ON CONFLICT (declaration_id, enrolment_id) DO NOTHING;

-- name: DeleteMDMStandingDeclarationAssignment :execrows
DELETE FROM mdm_declaration_assignments
WHERE declaration_id = sqlc.arg(declaration_id)
  AND enrolment_id = sqlc.arg(enrolment_id)
  AND standing_assignment_id = sqlc.arg(standing_assignment_id);

-- name: SetMDMStandingDeclarationAssignmentOwner :execrows
UPDATE mdm_declaration_assignments
SET standing_assignment_id = sqlc.arg(next_assignment_id)
WHERE declaration_id = sqlc.arg(declaration_id)
  AND enrolment_id = sqlc.arg(enrolment_id)
  AND standing_assignment_id = sqlc.arg(prior_assignment_id);

-- name: TryLockMDMDeclarationManifest :one
-- The same key as LockMDMDeclarationManifest, without waiting: a standing
-- claim never queues behind a declaration writer from inside an enrolment's
-- manifest evaluation, which already holds that enrolment.
SELECT pg_try_advisory_xact_lock(
    ('x' || substr(replace(sqlc.arg(declaration_id)::uuid::text, '-', ''), 1, 8))::bit(32)::integer,
    ('x' || substr(replace(sqlc.arg(declaration_id)::uuid::text, '-', ''), 9, 8))::bit(32)::integer
)::boolean AS locked;
