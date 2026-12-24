package enrolmentlife

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// profileRetryNotBefore is read-only guidance: when the issuance's refused
// identity may Authenticate again. The audit has no authority to change a
// channel.
func profileRetryNotBefore(ctx context.Context, tx pgx.Tx, issuance uuid.UUID, now time.Time) (*time.Time, error) {
	channel, err := refusedFirstEnrolmentChannel(ctx, tx, issuance, now)
	if err != nil || channel == "" {
		return nil, err
	}
	hold, err := mdm.ReadDeviceChannelHold(ctx, tx, channel)
	if err != nil || hold.Enrolment != uuid.Nil {
		return nil, err
	}
	return hold.Until, nil
}

// refusedFirstEnrolmentChannel is the active device channel whose hold, from
// a lineage that has no enrolment there yet, refused the issuance's identity
// within the last FirstTokenUpdateWindow, or "" when retained evidence cannot
// name exactly one.
func refusedFirstEnrolmentChannel(ctx context.Context, tx pgx.Tx, issuance uuid.UUID, now time.Time) (string, error) {
	var subject uuid.UUID
	var kind string
	var refusedAt time.Time
	windowStart := now.Add(-mdm.FirstTokenUpdateWindow)
	// Match the exact issued certificate, still unbound and unrevoked (a
	// refusal no longer revokes it), to its refusal inside the hold window.
	// A certificate since bound to a channel, revoked or expired is not
	// waiting on that refusal. Old or missing evidence is unknown.
	err := tx.QueryRow(ctx, `SELECT a.subject_id, a.data->>'subjectKind', a.occurred_at
FROM mdm_profile_issuance_receipts r
JOIN mdm_issued_profile_identities issued USING(challenge_sha256)
JOIN mdm_scep_identities i USING(certificate_sha256)
JOIN audit_events a ON a.data->>'certificateSha256'=encode(i.certificate_sha256,'hex')
WHERE r.id=$1 AND i.device_channel_id IS NULL AND i.revoked_at IS NULL AND i.expires_at>$2
  AND a.event_type=$3 AND a.actor_user_id IS NULL AND a.occurred_at BETWEEN $4 AND $2
  AND NOT EXISTS (SELECT 1 FROM mdm_retired_profile_lineages retired WHERE retired.challenge_sha256=r.challenge_sha256)
ORDER BY a.occurred_at DESC, a.id DESC LIMIT 1`, issuance, now, string(audit.MDMEnrolmentRebindRefused), windowStart).Scan(&subject, &kind, &refusedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	// The enrolment UUID survives Authenticate. Its refusal does not name
	// the holding association or authentication generation, so a timed
	// hold read by that UUID could belong to a different installation.
	if audit.MDMRebindSubjectKind(kind) != audit.MDMRebindSubjectDeviceChannel {
		return "", nil
	}
	channel, err := findTimedHoldChannel(ctx, tx, subject, now, windowStart, refusedAt)
	if err != nil || channel == "" {
		return "", err
	}
	if err = mdm.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdm.ErrEnrolmentRetired) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	return channel, nil
}

// A device-channel subject predates the first TokenUpdate. Match the exact
// channel and its sole retained association. Authenticate replaces those
// rows, so an association created strictly before the refusal (not merely a
// certificate issued before it) still identifies the signer on that channel.
// With more than one association we cannot attribute the current deadline.
func findTimedHoldChannel(ctx context.Context, tx pgx.Tx, subject uuid.UUID, now, windowStart, refusedAt time.Time) (string, error) {
	rows, err := tx.Query(ctx, `SELECT a.device_channel_id
FROM mdm_certificate_auth_associations a
JOIN mdm_scep_identities i USING(certificate_sha256)
JOIN mdm_issued_profile_identities issued USING(certificate_sha256)
WHERE i.issued_at>$1 AND i.issued_at<=a.created_at AND a.created_at<$2
  AND i.expires_at>$3 AND i.revoked_at IS NULL AND i.device_channel_id=a.device_channel_id
  AND NOT EXISTS (SELECT 1 FROM mdm_certificate_auth_associations other
    WHERE other.device_channel_id=a.device_channel_id AND other.certificate_sha256<>a.certificate_sha256)
  AND NOT EXISTS (SELECT 1 FROM mdm_ade_profile_provenance ade WHERE ade.challenge_sha256=issued.challenge_sha256)`, windowStart, refusedAt, now)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	for rows.Next() {
		var channel string
		if err := rows.Scan(&channel); err != nil {
			return "", err
		}
		if uuid.NewSHA1(uuid.NameSpaceURL, []byte("brewmdm:mdm-device:"+channel)) == subject {
			return channel, nil
		}
	}
	return "", rows.Err()
}
