package checkin

import (
	"context"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// ErrChannelRebindRefused is the typed refusal of a non-ADE Authenticate that
// would rebind a held device channel to an identity from another profile
// lineage. It is an ErrUnauthenticated to the device.
var ErrChannelRebindRefused = fmt.Errorf("%w: MDM device channel rebind refused", ErrUnauthenticated)

// An OTA profile challenge is an Owner-issued bearer that names no device, so
// a fresh identity proves neither hardware nor channel ownership. The binding
// is therefore lineage plus channel state:
//
//   - an identity from a lineage that already holds a live association on the
//     channel (Authenticate retry, SCEP renewal) passes;
//   - otherwise the channel's hold (mdm.ReadDeviceChannelHold) decides: a
//     checked-out channel (CheckOut after profile removal, or an Owner
//     release) accepts a new lineage; an enabled channel, or one whose live
//     lineage has completed a TokenUpdate on it, refuses until CheckOut,
//     release or retirement; and a live association still awaiting its
//     lineage's first TokenUpdate (first enrolment, or a profile reinstalled
//     after CheckOut or release) refuses only within FirstTokenUpdateWindow of
//     its identity's issuance.
//
// The hold is "device enrolment not checked out", not "enabled": Authenticate
// itself disables the channel until TokenUpdate, and only CheckOut, release
// and retirement set checked_out, so the hold survives that window.
//
// ADE identities never reach this check; their lifecycle owner binds them.
// Call while holding the channel lock and the target mutation scope. On
// refusal the audit is appended and committed in tx, and tx is finished. The
// refused identity is not revoked (#2884): it may
// Authenticate once CheckOut, an Owner release, retirement or the lapse of a
// timed hold ends the hold, like any other lineage.
func refuseForeignLineageRebind(ctx context.Context, tx pgx.Tx, deviceChannelID string, certificate [32]byte, at time.Time) error {
	hold, err := mdmboundary.ReadDeviceChannelHold(ctx, tx, deviceChannelID)
	if err != nil || !hold.Held {
		return err
	}
	var sameLineage bool
	if err = tx.QueryRow(ctx, `
		SELECT EXISTS (
		    SELECT 1
		    FROM mdm_certificate_auth_associations AS association
		    JOIN mdm_scep_identities AS identity ON identity.certificate_sha256 = association.certificate_sha256
		    JOIN mdm_issued_profile_identities AS current ON current.certificate_sha256 = association.certificate_sha256
		    JOIN mdm_issued_profile_identities AS incoming ON incoming.challenge_sha256 = current.challenge_sha256
		    WHERE association.device_channel_id = $1
		      AND identity.revoked_at IS NULL
		      AND identity.expires_at > clock_timestamp()
		      AND incoming.certificate_sha256 = $2
		)`, deviceChannelID, certificate[:]).Scan(&sameLineage); err != nil || sameLineage {
		return err
	}
	// The audit subject is the held device enrolment or, before the first
	// TokenUpdate creates one, the device-channel subject; the row names which.
	subject, kind := hold.Enrolment, audit.MDMRebindSubjectEnrolment
	if subject == uuid.Nil {
		subject, kind = mdmDeviceChannelSubject(deviceChannelID), audit.MDMRebindSubjectDeviceChannel
	}
	// One audit row per refused identity and enrolment per hour: a repeating
	// device cannot grow the audit table without bound.
	var recorded bool
	if err = tx.QueryRow(ctx, `
		SELECT EXISTS (
		    SELECT 1 FROM audit_events
		    WHERE occurred_at > clock_timestamp() - interval '1 hour'
		      AND event_type = $1
		      AND subject_id = $2
		      AND data ->> 'certificateSha256' = $3
		)`, string(audit.MDMEnrolmentRebindRefused), subject, hex.EncodeToString(certificate[:])).Scan(&recorded); err != nil {
		return err
	}
	if recorded {
		return ErrChannelRebindRefused
	}
	entry, err := audit.NewMDMEnrolmentRebindRefused(audit.Server(), subject, kind, certificate, at)
	if err != nil {
		return err
	}
	if err = audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	return ErrChannelRebindRefused
}

// FirstTokenUpdateWindow is the hold on a live association awaiting its
// lineage's first TokenUpdate (mdm.FirstTokenUpdateWindow).
const FirstTokenUpdateWindow = mdmboundary.FirstTokenUpdateWindow

// mdmDeviceChannelSubject is the name-based device-channel audit subject, the
// same derivation as FileVault escrow audit (filevault.ingest).
func mdmDeviceChannelSubject(deviceChannelID string) uuid.UUID {
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+deviceChannelID))
}
