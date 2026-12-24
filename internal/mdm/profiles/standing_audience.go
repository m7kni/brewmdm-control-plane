package profiles

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// StandingProfilePlatformTx returns the positively qualified standing profile
// platform, or empty when this enrolment does not currently qualify. Callers
// must hold the target mutation scope when acting on this read. The live rights
// row is written by TokenUpdate and archived by Authenticate, not inherited
// from an earlier generation or read from an agent's device facts.
func StandingProfilePlatformTx(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, input RouteInputs, decision RouteDecision) (string, error) {
	target := input.Target
	if schema.ValidateTarget(target) != nil || target.Channel != "device" || target.Scope != "system" || target.Enrollment == "user" ||
		(target.Platform != "macos" && target.Platform != "ios") {
		return "", nil
	}
	var rights int64
	err := tx.QueryRow(ctx, `SELECT rights.rights_mask
FROM mdm_enrolments e
JOIN mdm_devices d USING(device_channel_id)
JOIN mdm_issued_access_rights rights ON rights.enrolment_id=e.id
WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
AND e.token_update_tally>0 AND d.authentication_generation IS NOT NULL
AND NOT EXISTS(SELECT 1 FROM mdm_retired_device_channels retired WHERE retired.device_channel_id=e.device_channel_id)
AND EXISTS(SELECT 1 FROM mdm_certificate_auth_associations association
 JOIN mdm_scep_identities identity ON identity.certificate_sha256=association.certificate_sha256
 JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=identity.certificate_sha256
 WHERE association.device_channel_id=e.device_channel_id AND identity.device_channel_id=e.device_channel_id
 AND identity.revoked_at IS NULL AND identity.expires_at>clock_timestamp()
 AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=issued.challenge_sha256))`, enrolment).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if decision.Route == RouteImperative {
		right, err := schema.RequiredAccessRight("InstallProfile", target)
		if err != nil || right != "AllowInstallationRemoval" || !schema.AllowsAccessRight(rights, right) {
			return "", nil
		}
	}
	return target.Platform, nil
}
