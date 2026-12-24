package inventory

// CurrentFleetCertificateReceiptsSQL supplies the FROM and eligibility clauses
// for readers of current certificate receipts. Its aliases are c (certificate),
// r (receipt) and e (enrolment); $1 is the database evaluation time and $2 is
// the issued AllowInspection bit. Neither stale evidence nor the absence of a
// receipt counts as a current certificate. Apple limits CertificateList on a
// User Enrollment device channel to managed certificates at the source.
func CurrentFleetCertificateReceiptsSQL() string {
	return ` FROM mdm_device_certificates c
 JOIN mdm_device_certificate_expiry_receipts r USING (enrolment_id, source, item_key)
 JOIN mdm_enrolments e ON e.id=c.enrolment_id
 WHERE c.state='parsed' AND isfinite(c.not_after) AND r.observed_at<=$1::timestamptz
   AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL
   AND e.enrolment_type IN ('device','user-enrollment-device')
   AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
   AND NOT EXISTS (SELECT 1 FROM mdm_retirement_enrolments retired WHERE retired.enrolment_id=e.id AND NOT EXISTS(SELECT 1 FROM mdm_device_channel_reinstatements reinstated WHERE reinstated.retirement_id=retired.retirement_id))
   AND NOT EXISTS (SELECT 1 FROM mdm_enrolments newer WHERE newer.device_channel_id=e.device_channel_id
     AND newer.user_channel_id IS NULL AND newer.enabled AND NOT newer.checked_out
     AND (newer.updated_at,newer.id)>(e.updated_at,e.id))
   AND (c.source='declarative' OR EXISTS (SELECT 1 FROM mdm_issued_access_rights rights
     WHERE rights.enrolment_id=e.id AND (rights.rights_mask & $2::bigint)=$2::bigint))
   AND ` + CurrentCertificatePredicate("c")
}
