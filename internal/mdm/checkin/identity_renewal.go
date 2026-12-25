package checkin

import (
	"context"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// attachIdentityRenewal recognises a delivered replacement or a native
// renewal whose issuer already bound it to the device. Swap the one channel
// signer without resetting device or user enrolment state. The caller holds
// the channel, profile lineage and enrolment locks.
func attachIdentityRenewal(ctx context.Context, tx pgx.Tx, channel mdmboundary.EnrolmentChannel, cert *x509.Certificate, digest [32]byte) (mdmboundary.AuthenticateOutcome, bool, error) {
	var predecessor []byte
	var enrolment uuid.UUID
	var target string
	err := tx.QueryRow(ctx, `SELECT attempt.predecessor_sha256,e.id,e.device_channel_id
 FROM mdm_identity_renewal_attempts attempt JOIN mdm_enrolments e ON e.id=attempt.enrolment_id
 WHERE attempt.successor_sha256=$1`, digest[:]).Scan(&predecessor, &enrolment, &target)
	native := errors.Is(err, pgx.ErrNoRows)
	if native {
		// The issuer writes the native successor's channel before returning its
		// certificate. A normal initial Authenticate binds the first leaf, so an
		// already associated leaf is a renewal retry only if another leaf in
		// the same lineage was bound to this channel before it.
		err = tx.QueryRow(ctx, `SELECT a.certificate_sha256,e.id,next.device_channel_id
 FROM mdm_scep_identities next
 JOIN mdm_issued_profile_identities next_link USING(certificate_sha256)
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_enrolments e USING(device_channel_id)
 WHERE next.certificate_sha256=$1 AND e.user_channel_id IS NULL
 AND (a.certificate_sha256<>$1 OR EXISTS (
     SELECT 1 FROM mdm_issued_profile_identities prior_link
     JOIN mdm_scep_identities prior USING(certificate_sha256)
     WHERE prior_link.challenge_sha256=next_link.challenge_sha256
     AND prior.device_channel_id=next.device_channel_id AND prior.issued_at<next.issued_at))`, digest[:]).Scan(&predecessor, &enrolment, &target)
		if errors.Is(err, pgx.ErrNoRows) {
			return mdmboundary.AuthenticateOutcome{}, false, nil
		}
	}
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, true, err
	}
	if target != channel.DeviceChannelID || channel.UserChannelID != "" {
		return mdmboundary.AuthenticateOutcome{}, true, ErrUnauthenticated
	}
	var generation uuid.UUID
	var now time.Time
	var alreadyAttached bool
	err = tx.QueryRow(ctx, `SELECT d.authentication_generation,clock_timestamp(),a.certificate_sha256=$2
 FROM mdm_devices d
 JOIN mdm_enrolments e USING(device_channel_id)
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_scep_identities current ON current.certificate_sha256=a.certificate_sha256 AND current.device_channel_id=a.device_channel_id
 JOIN mdm_issued_profile_identities current_link ON current_link.certificate_sha256=a.certificate_sha256
 JOIN mdm_issued_profile_identities next_link ON next_link.certificate_sha256=$2 AND next_link.challenge_sha256=current_link.challenge_sha256
 JOIN mdm_scep_identities next ON next.certificate_sha256=next_link.certificate_sha256
 WHERE e.id=$1 AND e.enabled AND NOT e.checked_out AND e.enrolment_type=$3
 AND a.certificate_sha256 IN ($2,$4) AND current.revoked_at IS NULL
 AND next.revoked_at IS NULL AND next.certificate_der=$5 AND next.expires_at=$6
 AND (NOT $7::boolean OR (next.device_channel_id=e.device_channel_id AND current.expires_at>clock_timestamp()))`, enrolment, digest[:], channel.Type, predecessor, cert.Raw, cert.NotAfter, native).Scan(&generation, &now, &alreadyAttached)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && (generation == uuid.Nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter)) {
		return mdmboundary.AuthenticateOutcome{}, true, ErrUnauthenticated
	}
	if err != nil {
		return mdmboundary.AuthenticateOutcome{}, true, err
	}
	if !alreadyAttached {
		if !native {
			bound, err := tx.Exec(ctx, `UPDATE mdm_scep_identities SET device_channel_id=$1
 WHERE certificate_sha256=$2 AND device_channel_id IS NULL`, channel.DeviceChannelID, digest[:])
			if err != nil || bound.RowsAffected() != 1 {
				return mdmboundary.AuthenticateOutcome{}, true, ErrUnauthenticated
			}
		}
		if err := revokeSupersededProfileIdentities(ctx, tx, channel.DeviceChannelID, digest[:], pgconv.Timestamptz(now.UTC())); err != nil {
			return mdmboundary.AuthenticateOutcome{}, true, err
		}
		deleted, err := tx.Exec(ctx, `DELETE FROM mdm_certificate_auth_associations WHERE device_channel_id=$1 AND certificate_sha256=$2`, channel.DeviceChannelID, predecessor)
		if err != nil || deleted.RowsAffected() != 1 {
			return mdmboundary.AuthenticateOutcome{}, true, ErrUnauthenticated
		}
		if err := mdmdb.New(tx).InsertMDMCertificateAssociation(ctx, mdmdb.InsertMDMCertificateAssociationParams{DeviceChannelID: channel.DeviceChannelID, CertificateSha256: digest[:], CreatedAt: pgconv.Timestamptz(now.UTC())}); err != nil {
			return mdmboundary.AuthenticateOutcome{}, true, err
		}
	}
	return mdmboundary.AuthenticateOutcome{KnownChannel: true, Witness: mdmboundary.AuthenticationWitness{
		DeviceChannelID: channel.DeviceChannelID, EnrolmentID: pgconv.UUID(enrolment), Generation: pgconv.UUID(generation), SignerSHA256: digest,
	}}, true, nil
}
