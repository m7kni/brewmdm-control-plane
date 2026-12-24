package enrol

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/platform"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// adeDevicePlatform maps a signed MachineInfo PRODUCT hardware identifier to
// the enrolment profile platform. An unrecognised product is refused.
func adeDevicePlatform(product string) (Platform, bool) {
	family, _, _, ok := platform.ClassifyProduct(product, "")
	if !ok {
		return "", false
	}
	switch family {
	case "macos":
		return PlatformMacOS, true
	case "ios":
		return PlatformIOS, true
	}
	return "", false
}

// assignedADEProfile names the provider profile the device's synced readback
// carries on this ADE server, when that profile is defined locally for the
// same server and its platform matches the device. It is a candidate only:
// the bridge core and the issuer re-prove the same profile's assignment,
// receipt, readback and freshness under the sync-state fence. A device with
// no such profile is refused.
func assignedADEProfile(ctx context.Context, pool *pgxpool.Pool, server, serial string, device Platform) (string, error) {
	if pool == nil || server == "" || serial == "" || device == "" {
		return "", identityRefused(obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolAssignmentInputInvalid)
	}
	var profile, stored string
	err := pool.QueryRow(ctx, `SELECT p.profile_uuid,p.platform
 FROM mdm_ade_devices d
 JOIN mdm_ade_profiles p ON p.server_id=d.server_id AND p.profile_uuid=d.document->>'profile_uuid' AND p.defined_credential_version IS NOT NULL
 WHERE d.server_id=$1 AND d.serial_number=$2 AND NOT d.deleted AND d.document->>'profile_status' IN ('assigned','pushed')`, server, serial).Scan(&profile, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", identityRefused(obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolDeviceNotAssigned)
	}
	if err != nil {
		return "", adeStage(obs.StepADEEnrolAssignmentRead, err)
	}
	if len(profile) == 0 || len(profile) > 255 {
		return "", identityRefused(obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolAssignmentProfileInvalid)
	}
	// Provider IDs are opaque; do not parse them as payload UUIDs or normalize.
	for _, b := range []byte(profile) {
		if b < '!' || b > '~' {
			return "", identityRefused(obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolAssignmentProfileInvalid)
		}
	}
	if want, known := adeProfilePlatform(stored); !known || want != device {
		return "", identityRefused(obs.StepADEEnrolAssignmentRead, obs.CauseADEEnrolAssignmentPlatform)
	}
	return profile, nil
}
