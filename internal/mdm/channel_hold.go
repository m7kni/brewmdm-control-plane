package mdm

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// FirstTokenUpdateWindow bounds how long a live association whose profile
// lineage has not yet completed a TokenUpdate on the channel holds it,
// measured from its identity's SCEP issuance. It equals the 15-minute profile
// challenge lifetime (enrol.ReserveProfileIssuance): one profile install runs
// SCEP, Authenticate and the first TokenUpdate back to back, so a genuine
// device finishes well inside it. It is measured from issuance, not from the
// association, so repeated Authenticate retries cannot extend it, and a device
// that never sends TokenUpdate frees the channel once it passes.
const FirstTokenUpdateWindow = 15 * time.Minute

// DeviceChannelHold is whether a device channel refuses an Authenticate from
// another profile lineage, and for how long. The non-ADE rebind guard and the
// enrolment read both derive it here, so the console reports exactly the hold
// the guard enforces.
//
//   - No live association (unrevoked, unexpired identity) holds nothing.
//   - A device enrolment that is checked out (CheckOut, Owner release,
//     retirement) holds nothing until the next Authenticate clears that.
//   - An enabled device enrolment, or a live association whose lineage has
//     already completed a TokenUpdate on this channel, or one that carries no
//     issued profile provenance, holds the channel until CheckOut, an Owner
//     release or retirement. A completed TokenUpdate is either a live issued
//     rights row on the channel (inserted only by TokenUpdate, deleted only by
//     the next Authenticate, so it survives a push token reported dead, which
//     disables the enrolment without checking it out) or an archived one for
//     the live lineage (Authenticate archives the rights, as SCEP renewal does).
//   - Otherwise the live associations are awaiting their lineage's first
//     TokenUpdate (first enrolment, or a profile reinstalled after CheckOut or
//     release) and hold the channel only until the newest of their identities
//     is FirstTokenUpdateWindow old.
type DeviceChannelHold struct {
	Held bool
	// Enrolment is the held device enrolment, or uuid.Nil before the first
	// TokenUpdate creates one.
	Enrolment uuid.UUID
	// Until is nil while the hold lasts until CheckOut, an Owner release or
	// retirement, and otherwise the database time at which it lapses.
	Until *time.Time
}

type channelHoldQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// ReadDeviceChannelHold reads the hold on a device channel with the database
// clock. A mutator calls it while holding the channel lock; a reader gets the
// state as of its snapshot.
func ReadDeviceChannelHold(ctx context.Context, q channelHoldQuerier, deviceChannelID string) (DeviceChannelHold, error) {
	var (
		enrolment             pgtype.UUID
		anyEnrolment, settled bool
		live, windowOpen      bool
		windowEnd             pgtype.Timestamptz
	)
	err := q.QueryRow(ctx, `
		WITH live AS MATERIALIZED (
		    SELECT association.certificate_sha256, identity.issued_at, issued.challenge_sha256
		    FROM mdm_certificate_auth_associations AS association
		    JOIN mdm_scep_identities AS identity ON identity.certificate_sha256 = association.certificate_sha256
		    LEFT JOIN mdm_issued_profile_identities AS issued ON issued.certificate_sha256 = association.certificate_sha256
		    WHERE association.device_channel_id = $1
		      AND identity.revoked_at IS NULL
		      AND identity.expires_at > clock_timestamp()
		), open_enrolment AS MATERIALIZED (
		    SELECT enrolment.id, enrolment.enabled
		    FROM mdm_enrolments AS enrolment
		    WHERE enrolment.device_channel_id = $1
		      AND enrolment.user_channel_id IS NULL
		      AND NOT enrolment.checked_out
		    ORDER BY enrolment.id
		    LIMIT 1
		), window_end AS MATERIALIZED (
		    SELECT max(live.issued_at) + make_interval(secs => $2) AS at FROM live
		)
		SELECT
		    (SELECT id FROM open_enrolment),
		    EXISTS (SELECT 1 FROM mdm_enrolments WHERE device_channel_id = $1 AND user_channel_id IS NULL),
		    EXISTS (SELECT 1 FROM open_enrolment WHERE enabled)
		      OR EXISTS (
		          SELECT 1
		          FROM mdm_issued_access_rights AS rights
		          JOIN mdm_enrolments AS enrolment ON enrolment.id = rights.enrolment_id
		          WHERE enrolment.device_channel_id = $1
		      )
		      OR EXISTS (
		          SELECT 1 FROM live
		          WHERE live.challenge_sha256 IS NULL
		             OR EXISTS (
		                 SELECT 1
		                 FROM mdm_issued_access_rights_archive AS archive
		                 JOIN mdm_enrolments AS enrolment ON enrolment.id = archive.enrolment_id
		                 WHERE enrolment.device_channel_id = $1
		                   AND archive.challenge_sha256 = live.challenge_sha256
		             )
		      ),
		    EXISTS (SELECT 1 FROM live),
		    (SELECT at FROM window_end),
		    COALESCE((SELECT at > clock_timestamp() FROM window_end), false)`,
		deviceChannelID, FirstTokenUpdateWindow.Seconds()).Scan(&enrolment, &anyEnrolment, &settled, &live, &windowEnd, &windowOpen)
	if err != nil {
		return DeviceChannelHold{}, err
	}
	hold := DeviceChannelHold{}
	if enrolment.Valid {
		hold.Enrolment = uuid.UUID(enrolment.Bytes)
	}
	switch {
	case !live:
	case enrolment.Valid && settled:
		hold.Held = true
	case enrolment.Valid || !anyEnrolment:
		if windowOpen && windowEnd.Valid {
			until := windowEnd.Time.UTC()
			hold.Held, hold.Until = true, &until
		}
	}
	if !hold.Held {
		hold.Enrolment = uuid.Nil
	}
	return hold, nil
}
