package layercompose

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/standingprofile"
)

// retainStandingLibraryRevision lets a standing all-devices profile claim that
// is pinned to an earlier library revision serve the later revisions of that
// file, whether or not the console re-pinned the claim.
//
// The effective pin is the latest reinstall revision after the pinned one, or
// the pinned revision when none follows. A device that holds a revision at or
// after the effective pin keeps it; a device that holds an earlier one moves up
// to the effective pin; a device that holds none receives the latest revision,
// which is how a new-only revision after the effective pin reaches new devices
// only. A withdrawn unit keeps its row and profile but holds nothing.
func retainStandingLibraryRevision(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, claims []layerClaim) error {
	for i := range claims {
		claim := &claims[i]
		if claim.selector != "all-devices" || claim.profileID == nil {
			continue
		}
		var serve uuid.UUID
		err := tx.QueryRow(ctx, `SELECT selected.profile_id
FROM (SELECT $1::uuid AS profile_id,$2::uuid AS enrolment_id) pin
CROSS JOIN LATERAL (`+standingprofile.EffectiveRevisionSQL+`) selected`, *claim.profileID, enrolment).Scan(&serve)
		if errors.Is(err, pgx.ErrNoRows) {
			continue
		}
		if err != nil {
			return err
		}
		if serve == *claim.profileID {
			continue
		}
		if err := tx.QueryRow(ctx, `SELECT profile_uuid::text,raw_profile,raw_sha256,payload_types FROM mdm_profiles WHERE id=$1`, serve).Scan(&claim.profileUUID, &claim.raw, &claim.rawDigest, &claim.payloadTypes); err != nil {
			return err
		}
		claim.profileID = &serve
	}
	return nil
}
