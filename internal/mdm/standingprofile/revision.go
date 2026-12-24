// Package standingprofile shares revision selection between profile delivery
// and the read-only standing audience roll-up.
package standingprofile

// EffectiveRevisionSQL is a lateral read over pin.profile_id and
// pin.enrolment_id. No row means the assignment still serves its pinned body.
// New targets receive the latest body; existing targets retain their held body
// unless a later revision was saved for reinstall.
const EffectiveRevisionSQL = `
SELECT CASE WHEN held.revision IS NULL THEN latest.profile_id
            WHEN held.revision < COALESCE(reinstalled.revision,pinned.revision) THEN COALESCE(reinstalled.profile_id,pinned.profile_id)
            ELSE held.profile_id END AS profile_id
FROM mdm_profile_library_revisions pinned
JOIN LATERAL (SELECT profile_id,revision FROM mdm_profile_library_revisions
 WHERE profile_identifier=pinned.profile_identifier ORDER BY revision DESC LIMIT 1) latest ON latest.revision>pinned.revision
LEFT JOIN LATERAL (SELECT profile_id,revision FROM mdm_profile_library_revisions
 WHERE profile_identifier=pinned.profile_identifier AND reinstall AND revision>pinned.revision ORDER BY revision DESC LIMIT 1) reinstalled ON true
LEFT JOIN LATERAL (SELECT held.profile_id,held.revision FROM mdm_layer_units unit
 JOIN mdm_profile_assignments assignment ON assignment.id=unit.profile_assignment_id AND assignment.desired_present
 JOIN mdm_profile_library_revisions held ON held.profile_id=unit.profile_id AND held.profile_identifier=pinned.profile_identifier
 WHERE unit.enrolment_id=pin.enrolment_id ORDER BY held.revision DESC LIMIT 1) held ON true
WHERE pinned.profile_id=pin.profile_id`
