// Package declaration holds the one definition of an accepted Brewfile
// declaration, shared by the packages that publish Brewfiles and by the policy
// signer, which cannot import them.
package declaration

// AcceptedRows is publication custody OR separately marked,
// operator-adopted prospective authority for a positively witnessed fleet case.
// Actual qualified publications take precedence. Supersession binds to the
// observed legacy compiled revision, so a newer missing receipt cannot revive
// an older adoption. Neither old NULL modes nor historical rows are rewritten.
const AcceptedRows = `SELECT b.id AS brewfile_id,
 CASE WHEN c.authoritative IS NOT NULL OR a.brewfile_id IS NULL THEN c.source ELSE a.source END AS source,
 CASE WHEN c.authoritative IS NOT NULL OR a.brewfile_id IS NULL THEN c.authoritative ELSE a.authoritative END AS authoritative,
 CASE WHEN c.authoritative IS NOT NULL OR a.brewfile_id IS NULL THEN c.target_group_id ELSE NULL END AS target_group_id,
 CASE WHEN c.authoritative IS NOT NULL OR a.brewfile_id IS NULL THEN c.target_group_revision ELSE NULL END AS target_group_revision,
 CASE WHEN c.authoritative IS NOT NULL OR a.brewfile_id IS NULL THEN c.target_group_priority ELSE NULL END AS target_group_priority,
 CASE WHEN c.authoritative IS NOT NULL OR a.brewfile_id IS NULL THEN c.target_device_id ELSE NULL END AS target_device_id
 FROM brewfiles b
 LEFT JOIN brewfile_policy_contributions c ON c.brewfile_id=b.id
 LEFT JOIN brewfile_legacy_publication_adoptions a ON a.brewfile_id=b.id AND a.observed_legacy_policy_revision=b.compiled_policy_revision
 WHERE c.brewfile_id IS NOT NULL OR a.brewfile_id IS NOT NULL`
