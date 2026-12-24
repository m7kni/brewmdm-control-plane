package enrol

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

var ErrIdentityServiceUnavailable = errors.New("SCEP identity service unavailable")

var ErrIdentityRefused = errors.New("SCEP identity refused")

// PostgresIdentityStore persists initial challenges and issued identity authority.
type PostgresIdentityStore struct {
	pool        *pgxpool.Pool
	core        *adebridge.BridgeCore
	preparation *ade.CredentialPreparation
	owner       *PostgresIdentityStore
}

func NewPostgresIdentityStore(pool *pgxpool.Pool) *PostgresIdentityStore {
	return &PostgresIdentityStore{pool: pool}
}

// NewProfileIssuance atomically reserves a one-time SCEP challenge and the
// exact access-rights mask embedded in the profile that carries it.
func (store *PostgresIdentityStore) NewProfileIssuance(ctx context.Context, accessRights int) (ProfileIssuance, error) {
	if store == nil || store.pool == nil || accessRights < 1 || accessRights > AccessRights {
		return ProfileIssuance{}, errors.New("invalid MDM profile access rights")
	}
	tx, err := store.pool.Begin(ctx)
	if err != nil {
		return ProfileIssuance{}, errors.New("SCEP challenge unavailable")
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ProfileIssuance{}, errors.New("SCEP challenge unavailable")
	}
	issuance, _, err := ReserveProfileIssuance(ctx, tx, accessRights, now)
	if err != nil {
		return ProfileIssuance{}, errors.New("SCEP challenge unavailable")
	}
	if err = tx.Commit(ctx); err != nil {
		return ProfileIssuance{}, errors.New("SCEP challenge unavailable")
	}
	return issuance, nil
}
func (store *PostgresIdentityStore) Consume(ctx context.Context, challenge string) (bool, error) {
	if store == nil || store.pool == nil || store.core != nil {
		return false, ErrIdentityRefused
	}
	if len(challenge) != 43 {
		return false, nil
	}
	digest := sha256.Sum256([]byte(challenge))
	if err := refuseLegacyADE(ctx, store.pool, digest); err != nil {
		return false, err
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if held, err := issuerHoldsGrant(ctx, tx, digest); err != nil || !held {
		return false, err
	}
	count, err := mdmdb.New(tx).ConsumeMDMSCEPChallenge(ctx, digest[:])
	if err != nil || count != 1 {
		return false, err
	}
	return true, tx.Commit(ctx)
}
func (store *PostgresIdentityStore) RecordCertificate(ctx context.Context, certificate *x509.Certificate) error {
	if store == nil || store.pool == nil || certificate == nil || store.core != nil {
		return ErrIdentityRefused
	}
	digest := sha256.Sum256(certificate.Raw)
	return mdmdb.New(store.pool).RecordMDMSCEPIdentity(ctx, mdmdb.RecordMDMSCEPIdentityParams{CertificateSha256: digest[:], CertificateDer: certificate.Raw, ExpiresAt: pgtype.Timestamptz{Time: certificate.NotAfter, Valid: true}})
}

// RecordRenewedCertificate persists a fresh identity only when its authorised
// signer already carries immutable profile-issuance provenance. Each renewal
// appends another certificate link to that same issuance.
func (store *PostgresIdentityStore) RecordRenewedCertificate(ctx context.Context, signer, certificate *x509.Certificate) error {
	if store == nil || store.pool == nil || signer == nil || certificate == nil {
		return ErrIdentityRefused
	}
	if store.core != nil {
		return store.renewADE(ctx, signer, certificate, nil, nil, tokenIssuer{})
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	signerDigest := sha256.Sum256(signer.Raw)
	var deviceChannel pgtype.Text
	if err := tx.QueryRow(ctx, `
		SELECT device_channel_id
		FROM mdm_scep_identities
		WHERE certificate_sha256 = $1`, signerDigest[:]).Scan(&deviceChannel); err != nil || !deviceChannel.Valid {
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		return ErrIdentityRefused
	}
	if err := lockMDMRenewalDeviceChannel(ctx, tx, deviceChannel.String); err != nil {
		return err
	}
	if err := mdmboundary.RequireActiveDeviceChannel(ctx, tx, deviceChannel.String); err != nil {
		return ErrIdentityRefused
	}
	if err := mdmboundary.LockCertificateLineage(ctx, tx, signerDigest[:], true); err != nil {
		return ErrIdentityRefused
	}
	var challengeDigest []byte
	if err := tx.QueryRow(ctx, `
		SELECT issued.challenge_sha256
		FROM mdm_scep_identities AS identity
		JOIN mdm_certificate_auth_associations AS association
		  ON association.certificate_sha256 = identity.certificate_sha256
		 AND association.device_channel_id = identity.device_channel_id
		JOIN mdm_issued_profile_identities AS issued
		  ON issued.certificate_sha256 = identity.certificate_sha256
		WHERE identity.certificate_sha256 = $1
		  AND identity.revoked_at IS NULL
		  AND identity.expires_at > clock_timestamp()
		  AND EXISTS (
		      SELECT 1 FROM mdm_enrolments
		      WHERE device_channel_id = identity.device_channel_id AND enabled
		  )`, signerDigest[:]).Scan(&challengeDigest); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrIdentityRefused
		}
		return err
	}
	if len(challengeDigest) != sha256.Size {
		return ErrIdentityRefused
	}
	if err := refuseLegacyADE(ctx, tx, [32]byte(challengeDigest)); err != nil {
		return err
	}
	certificateDigest := sha256.Sum256(certificate.Raw)
	expiresAt := pgtype.Timestamptz{Time: certificate.NotAfter, Valid: true}
	if _, err := tx.Exec(ctx, `
		INSERT INTO mdm_scep_identities (certificate_sha256, certificate_der, expires_at)
		VALUES ($1, $2, $3)
		ON CONFLICT (certificate_sha256) DO NOTHING`, certificateDigest[:], certificate.Raw, expiresAt); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO mdm_issued_profile_identities (certificate_sha256, challenge_sha256)
		VALUES ($1, $2)
		ON CONFLICT (certificate_sha256) DO NOTHING`, certificateDigest[:], challengeDigest); err != nil {
		return err
	}
	var exact bool
	if err := tx.QueryRow(ctx, `
		SELECT EXISTS (
		    SELECT 1
		    FROM mdm_scep_identities AS identity
		    JOIN mdm_issued_profile_identities AS issued
		      ON issued.certificate_sha256 = identity.certificate_sha256
		    WHERE identity.certificate_sha256 = $1
		      AND identity.certificate_der = $2
		      AND identity.expires_at = $3
		      AND issued.challenge_sha256 = $4
		)`, certificateDigest[:], certificate.Raw, expiresAt, challengeDigest).Scan(&exact); err != nil {
		return err
	}
	if !exact {
		return ErrIdentityRefused
	}
	return tx.Commit(ctx)
}

func lockMDMRenewalDeviceChannel(ctx context.Context, tx pgx.Tx, deviceChannelID string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "brewmdm.mdm-device-channel/v1:"+deviceChannelID)
	return err
}
func (store *PostgresIdentityStore) AuthorizeCertificate(ctx context.Context, certificate *x509.Certificate) error {
	if store == nil || store.pool == nil || certificate == nil || (store.core != nil && (!store.configuredADE() || !boundedIdentityContext(ctx))) {
		return ErrIdentityRefused
	}
	digest := sha256.Sum256(certificate.Raw)
	if _, err := mdmdb.New(store.pool).AuthorizeMDMSCEPRenewal(ctx, digest[:]); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrIdentityRefused
		}
		return errors.Join(ErrIdentityServiceUnavailable, err)
	}
	return nil
}

// AuthorizeIssuedCertificate refuses unissued, expired or revoked identities.
func (store *PostgresIdentityStore) AuthorizeIssuedCertificate(ctx context.Context, certificate *x509.Certificate) error {
	if certificate == nil {
		return ErrIdentityRefused
	}
	digest := sha256.Sum256(certificate.Raw)
	if _, err := mdmdb.New(store.pool).GetMDMSCEPIdentity(ctx, digest[:]); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrIdentityRefused
		}
		return err
	}
	return nil
}

// ConsumeAndRecord accepts a challenge and persists the resulting identity.
func (store *PostgresIdentityStore) ConsumeAndRecord(ctx context.Context, challenge string, certificate *x509.Certificate) (bool, error) {
	if store == nil || store.pool == nil || len(challenge) != 43 || certificate == nil {
		return false, nil
	}
	if store.core != nil {
		return store.consumeADE(ctx, challenge, certificate, nil, tokenIssuer{})
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	queries := mdmdb.New(tx)
	digest := sha256.Sum256([]byte(challenge))
	if held, err := issuerHoldsGrant(ctx, tx, digest); err != nil || !held {
		return false, err
	}
	if allowed, err := store.allowSignedInUser(ctx, tx, digest[:]); err != nil || !allowed {
		return false, err
	}
	if err := mdmboundary.LockProfileLineage(ctx, tx, digest[:]); err != nil {
		return false, err
	}
	if err := mdmboundary.RequireActiveProfileLineage(ctx, tx, digest[:]); err != nil {
		if errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return false, nil
		}
		return false, err
	}
	if err := refuseLegacyADE(ctx, tx, digest); err != nil {
		return false, err
	}
	count, err := queries.ConsumeMDMSCEPChallenge(ctx, digest[:])
	if err != nil || count != 1 {
		return false, err
	}
	certificateDigest := sha256.Sum256(certificate.Raw)
	if err := queries.RecordMDMSCEPIdentity(ctx, mdmdb.RecordMDMSCEPIdentityParams{CertificateSha256: certificateDigest[:], CertificateDer: certificate.Raw, ExpiresAt: pgtype.Timestamptz{Time: certificate.NotAfter, Valid: true}}); err != nil {
		return false, err
	}
	result, err := tx.Exec(ctx, `
		INSERT INTO mdm_issued_profile_identities (certificate_sha256, challenge_sha256)
		SELECT $1, challenge_sha256
		FROM mdm_issued_profile_rights
		WHERE challenge_sha256 = $2`, certificateDigest[:], digest[:])
	if err != nil {
		return false, err
	}
	if result.RowsAffected() != 1 {
		return false, ErrIdentityRefused
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return true, nil
}

// allowSignedInUser holds eligibility through an initial certificate issue. It
// must precede profile-lineage locks. If the person is inactive, only the
// refusal commits and the caller must not continue to use the transaction.
func (store *PostgresIdentityStore) allowSignedInUser(ctx context.Context, tx pgx.Tx, digest []byte) (bool, error) {
	inactive, err := inactiveSignedInUser(ctx, tx, digest)
	if err != nil {
		return false, err
	}
	if inactive == uuid.Nil {
		return true, nil
	}
	if err := tx.Rollback(ctx); err != nil {
		return false, err
	}
	return false, store.auditInactiveSignedInUser(ctx, inactive, digest)
}

// inactiveSignedInUser answers the person who signed in for the profile that
// carries this challenge, when they may no longer enrol: their account, their
// identity or their directory record is not active. It is uuid.Nil for a person
// who may, and for a profile nobody signed in for. The account and identity are
// held against a concurrent deactivation until the certificate is recorded.
func inactiveSignedInUser(ctx context.Context, tx pgx.Tx, challengeDigest []byte) (uuid.UUID, error) {
	if user, found, err := inactiveAccountDrivenUser(ctx, tx, challengeDigest); err != nil || found {
		return user, err
	}
	var user, identity uuid.UUID
	var active bool
	err := tx.QueryRow(ctx, `SELECT person.id, identity.id, provider.state = 'active' AND person.state = 'active' AND identity.state = 'active'
FROM (SELECT profile_challenge_sha256,created_at,user_id,oidc_identity_id FROM user_enrolment_sign_ins
 UNION ALL SELECT challenge_sha256,authenticated_at,user_id,oidc_identity_id FROM mdm_ade_sign_in_attempts WHERE state='issued') AS sign_in
JOIN oidc_identities AS identity ON identity.id = sign_in.oidc_identity_id
JOIN oidc_connections AS provider ON provider.id = identity.connection_id
JOIN users AS person ON person.id = sign_in.user_id
WHERE sign_in.profile_challenge_sha256 = $1
FOR SHARE OF provider, identity, person`, challengeDigest).Scan(&user, &identity, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, nil
	}
	if err != nil {
		return uuid.Nil, err
	}
	if active {
		if err := tx.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM scim_identities WHERE oidc_identity_id = $1 AND NOT active)`, identity).Scan(&active); err != nil {
			return uuid.Nil, err
		}
	}
	if active {
		return uuid.Nil, nil
	}
	return user, nil
}

// Account-driven SCEP must still see the exact admitted directory link. Hold
// the Owner invariant before the binding or directory rows, as namespace
// retirement and SCIM deactivation both do. The grant is immutable.
func inactiveAccountDrivenUser(ctx context.Context, tx pgx.Tx, digest []byte) (uuid.UUID, bool, error) {
	var issued bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_account_driven_issuances WHERE challenge_sha256=$1)`, digest).Scan(&issued)
	if err != nil || !issued {
		return uuid.Nil, false, err
	}
	if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
		return uuid.Nil, true, err
	}
	var user, identity uuid.UUID
	var matched bool
	err = tx.QueryRow(ctx, `
SELECT issuance.user_id, issuance.oidc_identity_id,
  scim.active AND scim.user_id=issuance.user_id AND scim.oidc_identity_id=issuance.oidc_identity_id
  AND scim.user_name COLLATE "C" ~ '^[!-?A-~]+@[!-?A-~]+$' AND lower(scim.user_name COLLATE "C")=issuance.account
FROM mdm_account_driven_issuances issuance
JOIN mdm_account_driven_ceremonies ceremony ON ceremony.id=issuance.ceremony_id
JOIN scim_identities scim ON scim.id=ceremony.scim_identity_id
WHERE issuance.challenge_sha256=$1
FOR SHARE OF scim`, digest).Scan(&user, &identity, &matched)
	if err != nil {
		return uuid.Nil, true, err
	}
	if !matched {
		return user, true, nil
	}
	err = tx.QueryRow(ctx, `
SELECT provider.state='active' AND identity.state='active' AND person.state='active'
FROM oidc_identities identity
JOIN oidc_connections provider ON provider.id=identity.connection_id
JOIN users person ON person.id=identity.user_id
WHERE identity.id=$1 AND person.id=$2
FOR SHARE OF provider, identity, person`, identity, user).Scan(&matched)
	if err != nil {
		return uuid.Nil, true, err
	}
	if !matched {
		return user, true, nil
	}
	return uuid.Nil, true, nil
}

func (store *PostgresIdentityStore) auditInactiveSignedInUser(ctx context.Context, user uuid.UUID, digest []byte) error {
	return pgx.BeginFunc(ctx, store.pool, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		var attempt uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM mdm_ade_sign_in_attempts WHERE challenge_sha256=$1 AND user_id=$2 AND state='issued'`, digest, user).Scan(&attempt); err == nil {
			return audit.NewPostgresAppender().Append(ctx, tx, audit.ADEWebResult(user, attempt, "scep-user-inactive", now))
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		entry, err := audit.NewUserEnrolmentRefused(user, audit.UserEnrolmentStageProfile, audit.UserEnrolmentUserInactive, now.UTC())
		if err != nil {
			return err
		}
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	})
}

// CheckChallenge rejects unauthorised requests before certificate signing.
// ConsumeAndRecord remains the atomic, final acceptance point.
func (store *PostgresIdentityStore) CheckChallenge(ctx context.Context, challenge string) (bool, error) {
	if store == nil || store.pool == nil || (store.core != nil && (!store.configuredADE() || !boundedIdentityContext(ctx))) {
		return false, ErrIdentityRefused
	}
	if len(challenge) != 43 {
		return false, nil
	}
	digest := sha256.Sum256([]byte(challenge))
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if store.core != nil {
		var der []byte
		err = tx.QueryRow(ctx, replacementPredecessor, digest[:], "scep", tokenIssuer{}.id()).Scan(&der)
		if !errors.Is(err, pgx.ErrNoRows) {
			return err == nil, err
		}
		// A renewed or superseded delivery challenge is not an initial
		// issuance challenge. Only the latter carries issued profile rights.
		var initial bool
		if err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_issued_profile_rights WHERE challenge_sha256=$1)`, digest[:]).Scan(&initial); err != nil || !initial {
			return false, err
		}
	}
	if held, err := issuerHoldsGrant(ctx, tx, digest); err != nil || !held {
		return false, err
	}
	return mdmdb.New(tx).CheckMDMSCEPChallenge(ctx, digest[:])
}
