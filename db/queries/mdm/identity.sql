-- name: InsertMDMSCEPChallenge :exec
INSERT INTO mdm_scep_challenges (digest, expires_at) VALUES ($1, $2);

-- name: ConsumeMDMSCEPChallenge :execrows
UPDATE mdm_scep_challenges SET consumed_at = clock_timestamp()
WHERE digest = $1 AND protocol = 'scep' AND consumed_at IS NULL AND expires_at > clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256 = digest);

-- name: RecordMDMSCEPIdentity :exec
INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at)
VALUES ($1, $2, $3);

-- name: GetMDMSCEPIdentity :one
SELECT device_channel_id FROM mdm_scep_identities
WHERE mdm_scep_identities.certificate_sha256 = $1 AND revoked_at IS NULL AND expires_at > clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = mdm_scep_identities.device_channel_id)
 AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = mdm_scep_identities.certificate_sha256);

-- name: BindMDMSCEPIdentity :execrows
UPDATE mdm_scep_identities SET device_channel_id = sqlc.arg(device_channel_id)
WHERE mdm_scep_identities.certificate_sha256 = sqlc.arg(certificate_sha256)
 AND revoked_at IS NULL AND expires_at > clock_timestamp()
 AND (device_channel_id IS NULL OR device_channel_id = sqlc.arg(device_channel_id))
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = sqlc.arg(device_channel_id))
 AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = mdm_scep_identities.certificate_sha256);

-- name: AuthorizeMDMSCEPRenewal :one
-- A device renews by itself only at the CA that serves this endpoint. An
-- attested identity, and one that an operator's own CA issued, renew through a
-- replacement profile.
SELECT identity.certificate_sha256 FROM mdm_scep_identities AS identity
JOIN mdm_certificate_auth_associations AS association USING (certificate_sha256, device_channel_id)
WHERE identity.certificate_sha256 = $1 AND identity.revoked_at IS NULL AND identity.issuer_id IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_acme_enrolment_attestations a WHERE a.certificate_sha256 = identity.certificate_sha256)
 AND identity.expires_at > clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = identity.device_channel_id)
 AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = identity.certificate_sha256)
 AND EXISTS (SELECT 1 FROM mdm_enrolments WHERE device_channel_id = identity.device_channel_id AND enabled);

-- name: GetMDMAuthenticatedDeviceCertificate :one
SELECT association.device_channel_id FROM mdm_certificate_auth_associations AS association
WHERE association.device_channel_id = sqlc.arg(device_channel_id) AND association.certificate_sha256 = sqlc.arg(certificate_sha256)
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id = association.device_channel_id)
 AND NOT EXISTS (SELECT 1 FROM mdm_issued_profile_identities issued JOIN mdm_retired_profile_lineages retired USING (challenge_sha256) WHERE issued.certificate_sha256 = association.certificate_sha256)
 AND NOT EXISTS (SELECT 1 FROM mdm_scep_identities revoked WHERE revoked.certificate_sha256 = association.certificate_sha256 AND revoked.revoked_at IS NOT NULL)
 AND NOT EXISTS (SELECT 1 FROM mdm_enrolments WHERE normalised_id = sqlc.arg(normalised_id) AND checked_out);

-- name: CheckMDMSCEPChallenge :one
SELECT EXISTS (SELECT 1 FROM mdm_scep_challenges
WHERE digest = $1 AND protocol = 'scep' AND consumed_at IS NULL AND expires_at > clock_timestamp()
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256 = digest));
