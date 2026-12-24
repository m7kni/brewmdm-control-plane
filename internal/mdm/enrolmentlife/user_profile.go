package enrolmentlife

import (
	"context"
	"crypto/x509"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

// UserProfile is one enrolment profile issued to a person who signed in on the
// enrolment page (#1574), and the digest of the SCEP challenge it carries,
// which is what binds the enrolment to them.
type UserProfile struct {
	Signed          []byte
	ChallengeSHA256 [32]byte
	ExpiresAt       time.Time
}

// LockUserProfileIssuance takes the push custody lock IssueUserProfileTx needs,
// so a caller takes it before it locks the sign-in and the person it decides
// on, and never waits for custody while holding them.
func (s *Service) LockUserProfileIssuance(ctx context.Context, tx pgx.Tx) error {
	if s == nil || tx == nil {
		return ErrUnavailable
	}
	repository, err := onboarding.NewPostgresRepository(tx)
	if err != nil || repository.Lock(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}

// IssueUserProfileTx generates and verifies one downloadable Mac enrolment
// profile in the caller's transaction, exactly as Owner issuance does. It
// decides no authority and writes no audit: the caller has proved the sign-in,
// holds LockUserProfileIssuance, records the challenge and commits before any
// byte leaves the server. now is a database clock reading taken after those
// locks.
func (s *Service) IssueUserProfileTx(ctx context.Context, tx pgx.Tx, now time.Time) (UserProfile, error) {
	return s.issueOTAProfileTx(ctx, tx, now, enrol.VariantOTAMacOS)
}

func (s *Service) issueOTAProfileTx(ctx context.Context, tx pgx.Tx, now time.Time, variant enrol.Variant) (UserProfile, error) {
	if s == nil || tx == nil || now.IsZero() {
		return UserProfile{}, ErrUnavailable
	}
	custody, err := s.config.Custody.WithTransaction(tx)
	if err != nil {
		return UserProfile{}, ErrUnavailable
	}
	credential, err := custody.Load(ctx)
	if err != nil || credential.Certificate == nil || credential.Certificate.Leaf == nil {
		return UserProfile{}, ErrUnavailable
	}
	topic, err := custody.Topic(ctx)
	if err != nil || (s.config.Topic != "" && topic != s.config.Topic) {
		return UserProfile{}, ErrUnavailable
	}
	chain := append([]*x509.Certificate{credential.Certificate.Leaf}, s.config.SigningChain...)
	if !validCertificates(now, chain...) {
		return UserProfile{}, ErrUnavailable
	}
	issuance, challengeDigest, err := enrol.ReserveProfileIssuance(ctx, tx, enrol.AccessRights, now)
	if err != nil {
		return UserProfile{}, ErrUnavailable
	}
	organization := ""
	if s.config.Organization != nil {
		organization = s.config.Organization(ctx, tx)
	}
	config := enrol.Config{
		Variant: variant, Organization: organization, CheckInURL: s.config.CheckInURL, ServerURL: s.config.ServerURL, SCEPURL: s.config.SCEPURL,
		PushCertificate: credential.Certificate.Leaf, Issuance: issuance, Identifier: enrol.ProfileIdentifier,
		ProfileUUID: uuid.NewString(), MDMUUID: uuid.NewString(), SCEPUUID: uuid.NewString(),
	}
	profile, err := enrol.Generate(ctx, config, s.config.Signer)
	defer clear(profile.Payload)
	if err != nil || len(profile.Signed) == 0 || len(profile.Signed) > MaxProfileBytes || !verifyProfile(profile, s.config.SigningChain, now) {
		clear(profile.Signed)
		return UserProfile{}, ErrUnavailable
	}
	if err = enrol.RetainRenewalProfile(ctx, tx, challengeDigest, config); err != nil {
		clear(profile.Signed)
		return UserProfile{}, ErrUnavailable
	}
	return UserProfile{Signed: profile.Signed, ChallengeSHA256: challengeDigest, ExpiresAt: now.Add(profileLifetime)}, nil
}
