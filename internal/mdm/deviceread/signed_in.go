package deviceread

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
)

// EnrolmentSignedInUser is the person who signed in on the enrolment page for
// the profile this enrolment installed (#1574): its custodian.
type EnrolmentSignedInUser struct {
	Provider   string    `json:"provider"`
	SubjectID  string    `json:"subjectId"`
	UserName   *string   `json:"userName"`
	SignedInAt time.Time `json:"signedInAt"`

	userID     uuid.UUID
	identityID uuid.UUID
}

// readSignedInUser answers the person behind the device channel's current
// identity: the profile lineage it last authenticated with, through renewals.
// An enrolment that later installed another profile belongs to whoever signed
// in for that one, or to nobody.
func readSignedInUser(ctx context.Context, tx pgx.Tx, deviceChannelID string) (*EnrolmentSignedInUser, error) {
	var user EnrolmentSignedInUser
	err := tx.QueryRow(ctx, `SELECT identity.issuer, identity.subject,
	(SELECT directory.user_name FROM scim_identities AS directory WHERE directory.oidc_identity_id = identity.id),
	sign_in.created_at, sign_in.user_id, sign_in.oidc_identity_id
FROM (SELECT certificate_sha256 FROM mdm_certificate_auth_associations WHERE device_channel_id = $1 ORDER BY created_at DESC, certificate_sha256 LIMIT 1) AS current
JOIN mdm_issued_profile_identities AS issued ON issued.certificate_sha256 = current.certificate_sha256
JOIN (SELECT profile_challenge_sha256,created_at,user_id,oidc_identity_id FROM user_enrolment_sign_ins
 UNION ALL SELECT challenge_sha256,authenticated_at,user_id,oidc_identity_id FROM mdm_ade_sign_in_attempts WHERE state='issued') AS sign_in ON sign_in.profile_challenge_sha256 = issued.challenge_sha256
JOIN oidc_identities AS identity ON identity.id = sign_in.oidc_identity_id`, deviceChannelID).Scan(&user.Provider, &user.SubjectID, &user.UserName, &user.SignedInAt, &user.userID, &user.identityID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrUnavailable
	}
	user.SignedInAt = user.SignedInAt.UTC()
	return &user, nil
}

func readEnrolmentSignedInUser(ctx context.Context, tx pgx.Tx, enrolmentID uuid.UUID) (*EnrolmentSignedInUser, error) {
	var channel string
	if err := tx.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id = $1`, enrolmentID).Scan(&channel); err != nil {
		return nil, ErrUnavailable
	}
	return readSignedInUser(ctx, tx, channel)
}

// assignSignedInCustodian makes the person who signed in for the channel's
// profile the custodian of the agent device an Owner has just bound it to. It
// never replaces a live assignment, and a person who is no longer active is not
// assigned.
func assignSignedInCustodian(ctx context.Context, tx pgx.Tx, deviceChannelID string, deviceID uuid.UUID, now time.Time) error {
	user, err := readSignedInUser(ctx, tx, deviceChannelID)
	if err != nil || user == nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM managed_endpoints WHERE id = $1 FOR UPDATE`, deviceID); err != nil {
		return ErrUnavailable
	}
	view, err := deviceassignment.Read(ctx, tx, deviceID.String(), 0)
	if err != nil {
		return ErrUnavailable
	}
	if view.Holder != deviceassignment.HolderUnassigned {
		return nil
	}
	var enrolmentID uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id = $1 AND user_channel_id IS NULL ORDER BY enabled DESC, id LIMIT 1`, deviceChannelID).Scan(&enrolmentID); err != nil {
		return ErrUnavailable
	}
	result, err := deviceassignment.AssignTx(ctx, tx, deviceassignment.Input{
		DeviceID: deviceID.String(), Source: deviceassignment.SourceEnrolment, EnrolmentID: enrolmentID.String(),
		Provider: user.Provider, SubjectID: user.SubjectID, SignInIdentityID: user.identityID,
	}, now)
	switch {
	case errors.Is(err, deviceassignment.ErrUnresolved), errors.Is(err, deviceassignment.ErrConflict):
		return nil
	case err != nil:
		return ErrUnavailable
	case result.Outcome != deviceassignment.OutcomeRecorded:
		return nil
	}
	entry, err := audit.NewDeviceDirectoryAssignment(audit.DeviceDirectoryAssignment{
		Event: audit.DeviceDirectoryAssignmentSet, Actor: user.userID, Device: deviceID, Assignment: uuid.MustParse(result.Assignment.ID), Holder: "user", At: now.UTC(),
	})
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}
