package mdm

import (
	"context"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

var ErrEnrolmentRetired = errors.New("MDM enrolment authority refused")
var ErrIssuedRightsProvenance = errors.New("MDM issued rights provenance is incomplete")

// The advisory lock keys of a device channel and a profile lineage.
const (
	deviceChannelLock  = "brewmdm.mdm-device-channel/v1:"
	profileLineageLock = "brewmdm.mdm-profile-lineage/v1:"
)

func LockDeviceChannel(ctx context.Context, tx pgx.Tx, channel string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, deviceChannelLock+channel)
	return err
}
func LockProfileLineage(ctx context.Context, tx pgx.Tx, digest []byte) error {
	if len(digest) != 32 {
		return ErrEnrolmentRetired
	}
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, profileLineageLock+hex.EncodeToString(digest))
	return err
}

// RequireActiveDeviceChannel is called while holding its advisory lock by every
// mutator. Retirement holds the same lock until its tombstone commits.
func RequireActiveDeviceChannel(ctx context.Context, tx pgx.Tx, channel string) error {
	var retired bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id=$1)`, channel).Scan(&retired); err != nil {
		return err
	}
	if retired {
		return ErrEnrolmentRetired
	}
	return nil
}
func RequireActiveProfileLineage(ctx context.Context, tx pgx.Tx, digest []byte) error {
	var retired bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_retired_profile_lineages WHERE challenge_sha256=$1)`, digest).Scan(&retired); err != nil {
		return err
	}
	if retired {
		return ErrEnrolmentRetired
	}
	return nil
}

// LockCertificateLineage closes the unbound-renewal race. Call after the channel
// lock, before any identity/association row mutation. Optional legacy identities
// still receive the channel barrier and any existing lineage barrier.
func LockCertificateLineage(ctx context.Context, tx pgx.Tx, certificate []byte, required bool) error {
	var digest []byte
	err := tx.QueryRow(ctx, `SELECT challenge_sha256 FROM mdm_issued_profile_identities WHERE certificate_sha256=$1`, certificate).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) && !required {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrEnrolmentRetired
	}
	if err != nil {
		return err
	}
	if err = LockProfileLineage(ctx, tx, digest); err != nil {
		return err
	}
	return RequireActiveProfileLineage(ctx, tx, digest)
}

// ArchiveIssuedRights preserves the exact existing Authenticate contract:
// one exact provenance row for every live rights row, then remove only live rights.
func ArchiveIssuedRights(ctx context.Context, tx pgx.Tx, channel string, at time.Time) error {
	var live, archived int64
	err := tx.QueryRow(ctx, `
 WITH live AS MATERIALIZED (
   SELECT rights.enrolment_id, rights.rights_kind, rights.rights_mask, rights.issued_at
   FROM mdm_issued_access_rights rights JOIN mdm_enrolments enrolment ON enrolment.id=rights.enrolment_id
   WHERE enrolment.device_channel_id=$1
 ), provenance AS MATERIALIZED (
   SELECT live.enrolment_id, association.certificate_sha256, identity.challenge_sha256, live.rights_kind, live.rights_mask, live.issued_at
   FROM live JOIN mdm_enrolments enrolment ON enrolment.id=live.enrolment_id
   JOIN mdm_certificate_auth_associations association ON association.device_channel_id=enrolment.device_channel_id
   JOIN mdm_issued_profile_identities identity ON identity.certificate_sha256=association.certificate_sha256
   JOIN mdm_issued_profile_rights profile ON profile.challenge_sha256=identity.challenge_sha256 AND profile.rights_kind=live.rights_kind AND profile.rights_mask=live.rights_mask
 ), archived AS (
   INSERT INTO mdm_issued_access_rights_archive(enrolment_id,certificate_sha256,challenge_sha256,rights_kind,rights_mask,issued_at,archived_at)
   SELECT enrolment_id,certificate_sha256,challenge_sha256,rights_kind,rights_mask,issued_at,$2 FROM provenance RETURNING 1
 ) SELECT (SELECT count(*) FROM live),(SELECT count(*) FROM archived)`, channel, at).Scan(&live, &archived)
	if err != nil {
		return err
	}
	if live != archived {
		return ErrIssuedRightsProvenance
	}
	result, err := tx.Exec(ctx, `DELETE FROM mdm_issued_access_rights rights USING mdm_enrolments enrolment WHERE rights.enrolment_id=enrolment.id AND enrolment.device_channel_id=$1`, channel)
	if err != nil {
		return err
	}
	if result.RowsAffected() != live {
		return ErrIssuedRightsProvenance
	}
	return nil
}
