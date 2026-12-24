package checkin

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// A retired device channel comes back under management when the device enrols
// again from a freshly issued profile, as in established MDM products: the
// device reappears on its existing enrolment record (issue #2941). Retirement
// keeps denying everything it retired. The incoming identity must be unbound,
// unrevoked and unexpired, from a profile lineage no retirement covers, never
// retired itself, never an ADE profile and never an identity renewal. Its
// Authenticate moves the channel's current retirement tombstone into
// mdm_device_channel_reinstatements and revokes every identity that retirement
// named. The retirement receipt, its lineages, identities and enrolments stay
// as immutable history.

// lockAuthenticateDeviceChannel is lockMDMDeviceChannel for Authenticate. A
// retired channel passes only when reinstatable and the incoming identity
// qualifies; reinstateRetiredDeviceChannel then moves the tombstone in the
// same transaction. Every other check-in keeps lockMDMDeviceChannel.
func lockAuthenticateDeviceChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string, certificate []byte, reinstatable, checkout bool) error {
	lock := mdmboundary.LockEnrolmentChange
	if checkout {
		lock = mdmboundary.LockCheckOutChange
	}
	if err := lock(ctx, tx, deviceChannelID); err != nil {
		return err
	}
	err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, deviceChannelID)
	if !errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return err
	}
	if !reinstatable {
		return ErrUnauthenticated
	}
	qualifies, err := identityReinstatesRetiredChannel(ctx, tx, certificate)
	if err != nil {
		return err
	}
	if !qualifies {
		return ErrUnauthenticated
	}
	return nil
}

func identityReinstatesRetiredChannel(ctx context.Context, tx pgx.Tx, certificate []byte) (bool, error) {
	var qualifies bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(
 SELECT 1 FROM mdm_scep_identities identity
 JOIN mdm_issued_profile_identities issued USING(certificate_sha256)
 WHERE identity.certificate_sha256=$1
   AND identity.device_channel_id IS NULL
   AND identity.revoked_at IS NULL
   AND identity.expires_at>clock_timestamp()
   AND NOT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages lineage WHERE lineage.challenge_sha256=issued.challenge_sha256)
   AND NOT EXISTS(SELECT 1 FROM mdm_retirement_identities retired WHERE retired.certificate_sha256=identity.certificate_sha256)
   AND NOT EXISTS(SELECT 1 FROM mdm_ade_profile_provenance ade WHERE ade.challenge_sha256=issued.challenge_sha256)
   AND NOT EXISTS(SELECT 1 FROM mdm_identity_renewal_attempts renewal WHERE renewal.successor_sha256=identity.certificate_sha256))`, certificate).Scan(&qualifies)
	return qualifies, err
}

// reinstateRetiredDeviceChannel runs inside Authenticate, under the channel
// lock, after the rebind guard and before any lifecycle write. It does nothing
// for a channel that is not retired.
func reinstateRetiredDeviceChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string, certificate []byte) error {
	var retired bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1)`, deviceChannelID).Scan(&retired); err != nil || !retired {
		return err
	}
	qualifies, err := identityReinstatesRetiredChannel(ctx, tx, certificate)
	if err != nil {
		return err
	}
	if !qualifies {
		return ErrUnauthenticated
	}
	moved, err := tx.Exec(ctx, `INSERT INTO mdm_device_channel_reinstatements(retirement_id,device_channel_id,retired_at,reinstated_at,challenge_sha256,certificate_sha256)
 SELECT tombstone.retirement_id,tombstone.device_channel_id,tombstone.retired_at,clock_timestamp(),issued.challenge_sha256,issued.certificate_sha256
 FROM mdm_retired_device_channels tombstone JOIN mdm_issued_profile_identities issued ON issued.certificate_sha256=$2
 WHERE tombstone.device_channel_id=$1`, deviceChannelID, certificate)
	if err != nil {
		return err
	}
	if moved.RowsAffected() != 1 {
		return ErrUnauthenticated
	}
	var removed int
	if err := tx.QueryRow(ctx, `SELECT release_reinstated_mdm_retired_device_channel($1)`, deviceChannelID).Scan(&removed); err != nil {
		return err
	}
	if removed != 1 {
		return ErrUnauthenticated
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_scep_identities identity SET revoked_at=clock_timestamp()
 FROM mdm_retirement_identities retired JOIN mdm_device_channel_reinstatements reinstated ON reinstated.retirement_id=retired.retirement_id
 WHERE reinstated.device_channel_id=$1 AND retired.certificate_sha256=identity.certificate_sha256
   AND identity.revoked_at IS NULL AND identity.certificate_sha256<>$2`, deviceChannelID, certificate)
	return err
}
