package remoteops

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// MobilePowerCommand maps the enrolment console's power actions to their Apple
// commands. The mobile path never exposes the macOS-only operations.
func MobilePowerCommand(action string) string {
	switch action {
	case "restart":
		return "RestartDevice"
	case "shutdown":
		return "ShutDownDevice"
	default:
		return ""
	}
}

// MobilePowerRefusal checks the same device facts and issued profile authority
// for the enrolment read and enqueue. It also admits the Owner's Setup Assistant
// release, whose own checks (automated enrolment, awaiting configuration, no
// release outstanding) enqueue makes next. A nonempty reason means no command can
// be offered; enqueue calls this while retaining the existing channel lock.
func MobilePowerRefusal(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, command string, target schema.Target, rights *int64) (string, error) {
	if (command != "RestartDevice" && command != "ShutDownDevice" && command != mdmboundary.DeviceConfiguredRequestType) || target.OS != "iOS" || target.Channel != "device" || target.Scope != "system" || target.Enrollment == "user" {
		return "This action requires an iPhone or iPad device enrolment.", nil
	}
	if !target.Supervised {
		return "This action requires supervision.", nil
	}
	if target.Enrollment != "supervised" {
		return "This action requires an iPhone or iPad device enrolment.", nil
	}
	right, err := schema.RequiredAccessRight(command, target)
	if err != nil {
		return "The observed device does not support this action.", nil
	}
	if rights == nil || !schema.AllowsAccessRight(*rights, right) {
		return "Issued access rights do not permit this action.", nil
	}
	// Signed TokenUpdate records the issued mask. Require the current channel
	// signer to still belong to the profile that issued that same mask.
	var bound bool
	err = tx.QueryRow(ctx, `SELECT EXISTS (
SELECT 1 FROM mdm_enrolments e
JOIN mdm_certificate_auth_associations a ON a.device_channel_id=e.device_channel_id
JOIN mdm_scep_identities i ON i.certificate_sha256=a.certificate_sha256 AND i.device_channel_id=a.device_channel_id
JOIN mdm_issued_profile_identities p ON p.certificate_sha256=i.certificate_sha256
JOIN mdm_issued_profile_rights r ON r.challenge_sha256=p.challenge_sha256
WHERE e.id=$1 AND r.rights_mask=$2 AND i.revoked_at IS NULL AND i.expires_at>clock_timestamp()
)`, enrolment, *rights).Scan(&bound)
	if err != nil {
		return "", err
	}
	if !bound {
		return "This action requires a current signed enrolment identity.", nil
	}
	return "", nil
}
