package observation

// LivePatcherTitleClaimsSQL is the exclusive hold, not reporting authority.
// Match claim.enrolment_id and item.target_bundle_identifier at the caller.
// A generation change alone cannot stop work already staged on the Mac.
const LivePatcherTitleClaimsSQL = `SELECT 1 FROM third_party_patcher_enrolment_title_claims claim
 JOIN mdm_package_catalogue_items item ON item.id=claim.item_id
 WHERE claim.state IN ('reserved','active','stopping')`
