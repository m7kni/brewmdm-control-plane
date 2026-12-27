package endpoint

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
)

// UserSignInMint is one pre-authorisation for the Mac of the person who signed
// in on the enrolment page (#1574).
type UserSignInMint struct {
	SignInID              uuid.UUID
	UserID                uuid.UUID
	EndpointUpdateVariant string
	Now                   time.Time
	ExpiresAt             time.Time
}

// UserSignInAuthorization carries the raw capability once, to its caller only.
type UserSignInAuthorization struct {
	ID         uuid.UUID
	InstanceID uuid.UUID
	Capability string
	ExpiresAt  time.Time
}

// MintForUserSignInTx mints the one pre-authorisation a sign-in may have, in
// the caller's transaction, with its audit. The caller has already proved the
// sign-in under lock. The authorisation has no target group: it places the Mac
// in none. A second mint for the same sign-in is ErrPreauthorizedEnrollmentConflict.
func (service *PreauthorizedEnrollmentService) MintForUserSignInTx(ctx context.Context, tx pgx.Tx, mint UserSignInMint) (UserSignInAuthorization, error) {
	if service == nil || service.appender == nil || service.random == nil || tx == nil || mint.SignInID == uuid.Nil || mint.UserID == uuid.Nil ||
		(mint.EndpointUpdateVariant != "test" && mint.EndpointUpdateVariant != "production") ||
		!mint.ExpiresAt.After(mint.Now) || mint.ExpiresAt.Sub(mint.Now) > PreauthorizedEnrollmentMaximumLifetime {
		return UserSignInAuthorization{}, ErrPreauthorizedEnrollmentInvalid
	}
	var instanceID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || !instanceID.Valid {
		return UserSignInAuthorization{}, fmt.Errorf("%w: read instance identity: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	raw := make([]byte, sha256.Size)
	defer clear(raw)
	if _, err := io.ReadFull(service.random, raw); err != nil {
		return UserSignInAuthorization{}, fmt.Errorf("%w: generate capability: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	lookupMAC := PreauthorizedEnrollmentLookupMAC(service.lookupKey, service.lookupVersion, raw)
	defer clear(lookupMAC)
	id, batchID := uuid.New(), uuid.New()
	command, err := tx.Exec(ctx, `INSERT INTO preauthorized_enrollment_authorizations (
		id, mint_batch_id, instance_id, lookup_key_version, lookup_mac, minted_by_user_id, minted_by_session_id,
		endpoint_update_variant, user_sign_in_id, expires_at, created_at
	) SELECT $1,$2,$3,$4,$5,$6,$7,$8,sign_in.id,$9,$10
	FROM user_enrolment_sign_ins AS sign_in WHERE sign_in.id = $7 AND sign_in.user_id = $6
	ON CONFLICT (user_sign_in_id) DO NOTHING`,
		pgconv.UUID(id), pgconv.UUID(batchID), instanceID, int16(service.lookupVersion), lookupMAC, pgconv.UUID(mint.UserID), pgconv.UUID(mint.SignInID), //nolint:gosec // constructor bounds the version to PostgreSQL smallint.
		mint.EndpointUpdateVariant, pgconv.Timestamptz(mint.ExpiresAt.UTC()), pgconv.Timestamptz(mint.Now.UTC()))
	if err != nil {
		return UserSignInAuthorization{}, fmt.Errorf("%w: insert sign-in authorization: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	if command.RowsAffected() != 1 {
		return UserSignInAuthorization{}, ErrPreauthorizedEnrollmentConflict
	}
	entry, err := audit.NewPreauthorizedEnrollmentMinted(mint.UserID.String(), id.String(), batchID.String(), mint.Now.UTC())
	if err != nil {
		return UserSignInAuthorization{}, fmt.Errorf("%w: build mint audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	if err := service.appender.Append(ctx, tx, entry); err != nil {
		return UserSignInAuthorization{}, fmt.Errorf("%w: append mint audit: %w", ErrPreauthorizedEnrollmentUnavailable, err)
	}
	return UserSignInAuthorization{ID: id, InstanceID: uuid.UUID(instanceID.Bytes), Capability: base64.RawURLEncoding.EncodeToString(raw), ExpiresAt: mint.ExpiresAt.UTC()}, nil
}

// portalClaimDeadlinesLive checks the three locked deadlines at the same wall
// time. A deadline does not admit an action at its exact expiry instant.
func portalClaimDeadlinesLive(now time.Time, authorization, claim, challenge pgtype.Timestamptz) bool {
	return authorization.Valid && claim.Valid && challenge.Valid &&
		preauthorizedAuthorizationLive(now, authorization.Time) && claim.Time.After(now) && challenge.Time.After(now)
}

// lockedUserSignIn is the person behind a sign-in authorisation.
type lockedUserSignIn struct {
	signInID, userID, identityID uuid.UUID
	issuer, subject              string
	active                       bool
}

// lockUserSignIn reads the person behind a sign-in authorisation and holds
// their account and identity against a concurrent deactivation. Callers invoke
// it only for an authorisation without a target group, which by the schema has
// a sign-in; the authorisation is already locked.
func lockUserSignIn(ctx context.Context, tx pgx.Tx, authorizationID pgtype.UUID) (lockedUserSignIn, error) {
	var locked lockedUserSignIn
	err := tx.QueryRow(ctx, `SELECT sign_in.id, person.id, identity.id, identity.issuer, identity.subject,
		provider.state = 'active' AND person.state = 'active' AND identity.state = 'active'
	FROM preauthorized_enrollment_authorizations AS authorization_row
	JOIN user_enrolment_sign_ins AS sign_in ON sign_in.id = authorization_row.user_sign_in_id
	JOIN oidc_identities AS identity ON identity.id = sign_in.oidc_identity_id
	JOIN oidc_connections AS provider ON provider.id = identity.connection_id
	JOIN users AS person ON person.id = sign_in.user_id
	WHERE authorization_row.id = $1
	FOR SHARE OF provider, identity, person`, authorizationID).Scan(&locked.signInID, &locked.userID, &locked.identityID, &locked.issuer, &locked.subject, &locked.active)
	if err != nil {
		return lockedUserSignIn{}, claimFailure(err)
	}
	if locked.active {
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM scim_identities WHERE oidc_identity_id = $1 AND NOT active)`, locked.identityID).Scan(&locked.active); err != nil {
			return lockedUserSignIn{}, claimFailure(err)
		}
	}
	return locked, nil
}

// refuseInactiveUserSignIn audits an agent claim the person may no longer have
// approved.
func refuseInactiveUserSignIn(ctx context.Context, tx pgx.Tx, signIn lockedUserSignIn, now time.Time) error {
	entry, err := audit.NewUserEnrolmentRefused(signIn.userID, audit.UserEnrolmentStageAgentApproval, audit.UserEnrolmentUserInactive, now.UTC())
	if err != nil {
		return err
	}
	return audit.NewPostgresAppender().Append(ctx, tx, entry)
}

// recordUserSignInCustodian makes the person who signed in the custodian of
// the endpoint their claim created, with its audit, in the completion
// transaction.
func recordUserSignInCustodian(ctx context.Context, tx pgx.Tx, appender audit.Appender, signIn lockedUserSignIn, deviceID uuid.UUID, now time.Time) error {
	result, err := deviceassignment.AssignTx(ctx, tx, deviceassignment.Input{
		DeviceID: deviceID.String(), Source: deviceassignment.SourceEnrolment, EnrolmentID: signIn.signInID.String(),
		Provider: signIn.issuer, SubjectID: signIn.subject, SignInIdentityID: signIn.identityID,
	}, now)
	if errors.Is(err, deviceassignment.ErrUnavailable) {
		return err
	}
	if err != nil { // The record of the person or the device refuses it.
		return ErrClaimUnavailable
	}
	if result.Outcome != deviceassignment.OutcomeRecorded {
		return nil
	}
	assignmentID, err := canonicalid.Read(result.Assignment.ID)
	if err != nil {
		return err
	}
	entry, err := audit.NewDeviceDirectoryAssignment(audit.DeviceDirectoryAssignment{
		Event: audit.DeviceDirectoryAssignmentSet, Actor: signIn.userID, Device: deviceID, Assignment: assignmentID, Holder: "user", At: now.UTC(),
	})
	if err != nil {
		return err
	}
	return appender.Append(ctx, tx, entry)
}
