// Package userenrol is the enrolment page for Macs outside Automated Device
// Enrolment (#1574). A person signs in with the instance identity provider,
// downloads one enrolment profile and one agent setup for their Mac, and is
// recorded as the person both belong to. The sign-in is not a console session.
// Every sign-in, download and refusal is audited.
package userenrol

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

var (
	// ErrSignedOut means the request carries no live page session.
	ErrSignedOut = errors.New("enrolment page session is unavailable")
	// ErrRefused means the person may not enrol a Mac here. The reason is in the
	// audit log only.
	ErrRefused = errors.New("enrolment is refused")
	// ErrAlreadyIssued means this sign-in already issued what was asked for.
	// Signing in again starts over.
	ErrAlreadyIssued = errors.New("enrolment material was already issued")
	// ErrNotOffered means this server does not offer what was asked for.
	ErrNotOffered  = errors.New("enrolment material is not offered")
	ErrUnavailable = errors.New("enrolment page is unavailable")
)

// tokenBytes is the entropy of a page session token.
const tokenBytes = sha256.Size

// Settings reads the enrolment policy as a single set of committed values.
type Settings interface {
	runtimesettings.Source
	ReadInTx(ctx context.Context, tx pgx.Tx, keys ...string) (runtimesettings.Source, error)
	OrganisationInTx(ctx context.Context, tx pgx.Tx) (runtimesettings.Organisation, error)
}

// IdentityAuthority revalidates the startup-bound OIDC identity under the
// same transaction that reads saved contact or issues material.
type IdentityAuthority interface {
	LockEnrolmentIdentityTx(context.Context, pgx.Tx, oidc.EnrolmentIdentity) (bool, error)
}

// ProfileIssuer issues a Mac enrolment profile in the caller's transaction.
type ProfileIssuer interface {
	LockUserProfileIssuance(ctx context.Context, tx pgx.Tx) error
	IssueUserProfileTx(ctx context.Context, tx pgx.Tx, now time.Time) (enrolmentlife.UserProfile, error)
}

// AgentAuthorizer mints the pre-authorisation that approves the agent's claim.
type AgentAuthorizer interface {
	MintForUserSignInTx(ctx context.Context, tx pgx.Tx, mint endpoint.UserSignInMint) (endpoint.UserSignInAuthorization, error)
}

// AgentPackages answers the agent release package a new Mac installs.
type AgentPackages interface {
	InstallPackageInTx(ctx context.Context, tx pgx.Tx) (update.InstallPackage, error)
	// OpenInstallPackage can wait minutes for the bytes, so it is called with no
	// transaction open.
	OpenInstallPackage(ctx context.Context, chosen update.InstallPackage) (update.PackageDownload, error)
}

// Config composes the service. Profiles is nil when Apple MDM is not
// configured, and Agents or Packages is nil when the agent half is not: the
// page then offers what is left.
type Config struct {
	Pool      *pgxpool.Pool
	Audit     audit.Appender
	Settings  Settings
	Authority IdentityAuthority
	Profiles  ProfileIssuer
	Agents    AgentAuthorizer
	Packages  AgentPackages
	// AgentOrigin is the origin a Mac's agent enrols with.
	AgentOrigin string
	Random      io.Reader
}

type Service struct {
	config          Config
	sessionLifetime time.Duration
	agentLifetime   time.Duration
}

var _ oidc.EnrolmentSignIns = (*Service)(nil)

func New(config Config) (*Service, error) {
	sessionLifetime, agentLifetime, err := enrolmentLifetimes()
	if err != nil {
		return nil, err
	}
	if config.Pool == nil || config.Audit == nil || config.Settings == nil || config.Authority == nil {
		return nil, ErrUnavailable
	}
	if config.Agents != nil && config.Packages != nil {
		origin, originErr := url.Parse(config.AgentOrigin)
		if originErr != nil || origin.Scheme != "https" || origin.Host == "" || origin.User != nil || origin.Path != "" || origin.RawQuery != "" || origin.Fragment != "" || origin.ForceQuery {
			return nil, ErrUnavailable
		}
	}
	if config.Random == nil {
		config.Random = rand.Reader
	}
	return &Service{
		config:          config,
		sessionLifetime: sessionLifetime,
		agentLifetime:   agentLifetime,
	}, nil
}

// EnrolmentOpen reports whether an Owner has the page on. A setting that cannot
// be read closes it.
func (service *Service) EnrolmentOpen(ctx context.Context) (bool, error) {
	return runtimesettings.EnrolmentPageEnabled.Get(ctx, service.config.Settings)
}

// admit decides, under lock, whether the person may enrol now. An empty
// refusal admits them.
func (service *Service) admit(ctx context.Context, tx pgx.Tx, identity oidc.EnrolmentIdentity) (audit.UserEnrolmentRefusal, error) {
	active, err := service.config.Authority.LockEnrolmentIdentityTx(ctx, tx, identity)
	if err != nil {
		return "", ErrUnavailable
	}
	if !active {
		return audit.UserEnrolmentUserInactive, nil
	}
	settings, err := service.config.Settings.ReadInTx(ctx, tx,
		runtimesettings.EnrolmentPageEnabled.Key(), runtimesettings.EnrolmentPageSCIMGroups.Key())
	if err != nil {
		return "", ErrUnavailable
	}
	open, err := runtimesettings.EnrolmentPageEnabled.Get(ctx, settings)
	if err != nil {
		return "", ErrUnavailable
	}
	if !open {
		return audit.UserEnrolmentPageOff, nil
	}
	groups, err := runtimesettings.EnrolmentPageSCIMGroups.Get(ctx, settings)
	if err != nil {
		return "", ErrUnavailable
	}
	refusal, err := oidc.CheckEnrolmentEntitlementTx(ctx, tx, identity.IdentityID, groups)
	if err != nil {
		return "", ErrUnavailable
	}
	return refusal, nil
}

// RecordSignInTx opens the page session of a person who signed in, or audits
// why they were refused, in the identity transaction.
func (service *Service) RecordSignInTx(ctx context.Context, tx pgx.Tx, identity oidc.EnrolmentIdentity, now time.Time) (oidc.EnrolmentSession, error) {
	refusal, err := service.admit(ctx, tx, identity)
	if err != nil {
		return oidc.EnrolmentSession{}, err
	}
	if refusal != "" {
		return oidc.EnrolmentSession{}, service.appendRefusal(ctx, tx, identity.UserID, audit.UserEnrolmentStageSignIn, refusal, now)
	}
	token := make([]byte, tokenBytes)
	defer clear(token)
	if _, err := io.ReadFull(service.config.Random, token); err != nil {
		return oidc.EnrolmentSession{}, ErrUnavailable
	}
	digest := tokenDigest(token)
	id, expiresAt := uuid.New(), now.Add(service.sessionLifetime)
	if _, err := tx.Exec(ctx, `INSERT INTO user_enrolment_sign_ins(id, user_id, oidc_identity_id, authority_digest, token_digest, created_at, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7)`, id, identity.UserID, identity.IdentityID, identity.AuthorityDigest[:], digest[:], now, expiresAt); err != nil {
		return oidc.EnrolmentSession{}, ErrUnavailable
	}
	entry, err := audit.NewUserEnrolmentSignedIn(identity.UserID, id, now.UTC())
	if err != nil || service.config.Audit.Append(ctx, tx, entry) != nil {
		return oidc.EnrolmentSession{}, ErrUnavailable
	}
	return oidc.EnrolmentSession{Token: base64.RawURLEncoding.EncodeToString(token), ExpiresAt: expiresAt.UTC()}, nil
}

// RefuseSignIn audits a verified identity the sign-in could not admit. It names
// the person only when the identity is one this instance already knows.
func (service *Service) RefuseSignIn(ctx context.Context, connectionID uuid.UUID, identity oidc.Identity) error {
	return store.WithTx(ctx, service.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		var userID uuid.UUID
		var active bool
		err = tx.QueryRow(ctx, `SELECT person.id, person.state = 'active' AND known.state = 'active' FROM oidc_identities AS known
JOIN oidc_connections AS provider ON provider.id = known.connection_id AND provider.state = 'active'
JOIN users AS person ON person.id = known.user_id
WHERE known.connection_id = $1 AND known.issuer = $2 AND known.subject = $3`, connectionID, identity.Issuer, identity.Subject).Scan(&userID, &active)
		reason := audit.UserEnrolmentUnavailable
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			userID, reason = uuid.Nil, audit.UserEnrolmentUserUnknown
		case err != nil:
			return ErrUnavailable
		case !active:
			reason = audit.UserEnrolmentUserInactive
		}
		return service.appendRefusal(ctx, tx, userID, audit.UserEnrolmentStageSignIn, reason, now)
	})
}

func (service *Service) appendRefusal(ctx context.Context, tx pgx.Tx, userID uuid.UUID, stage audit.UserEnrolmentStage, reason audit.UserEnrolmentRefusal, now time.Time) error {
	entry, err := audit.NewUserEnrolmentRefused(userID, stage, reason, now.UTC())
	if err != nil || service.config.Audit.Append(ctx, tx, entry) != nil {
		return ErrUnavailable
	}
	return nil
}

// RefuseUnattributedSignIn stores a closed fact for a consumed attempt that
// never proved a person. No request, provider or identity data is accepted.
func (service *Service) RefuseUnattributedSignIn(ctx context.Context, reason oidc.EnrolmentUnattributedRefusal) error {
	var fact audit.UserEnrolmentRefusal
	switch reason {
	case oidc.EnrolmentProviderCancelled:
		fact = audit.UserEnrolmentProviderCancelled
	case oidc.EnrolmentVerificationFailed:
		fact = audit.UserEnrolmentVerificationFailed
	default:
		return ErrUnavailable
	}
	return store.WithTx(ctx, service.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		return service.appendRefusal(ctx, tx, uuid.Nil, audit.UserEnrolmentStageSignIn, fact, now)
	})
}

// signIn is one live page session, locked.
type signIn struct {
	id            uuid.UUID
	identity      oidc.EnrolmentIdentity
	expiresAt     time.Time
	profileIssued bool
}

func tokenDigest(token []byte) [sha256.Size]byte {
	digest := sha256.New()
	_, _ = digest.Write([]byte("brewmdm.user-enrolment-session/v1\x00"))
	_, _ = digest.Write(token)
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result
}

// lockSignIn answers the live page session of token, or ErrSignedOut.
func lockSignIn(ctx context.Context, tx pgx.Tx, token string) (signIn, time.Time, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != tokenBytes {
		return signIn{}, time.Time{}, ErrSignedOut
	}
	digest := tokenDigest(raw)
	var found signIn
	var ended *time.Time
	var authorityDigest []byte
	err = tx.QueryRow(ctx, `SELECT id, user_id, oidc_identity_id, authority_digest, expires_at, ended_at, profile_challenge_sha256 IS NOT NULL FROM user_enrolment_sign_ins WHERE token_digest = $1 FOR UPDATE`, digest[:]).Scan(&found.id, &found.identity.UserID, &found.identity.IdentityID, &authorityDigest, &found.expiresAt, &ended, &found.profileIssued)
	if errors.Is(err, pgx.ErrNoRows) {
		return signIn{}, time.Time{}, ErrSignedOut
	}
	if err != nil {
		return signIn{}, time.Time{}, ErrUnavailable
	}
	if len(authorityDigest) != sha256.Size {
		return signIn{}, time.Time{}, ErrUnavailable
	}
	copy(found.identity.AuthorityDigest[:], authorityDigest)
	if ended != nil {
		return signIn{}, time.Time{}, ErrSignedOut
	}
	now, err := found.requireCurrentTime(ctx, tx)
	if err != nil {
		return signIn{}, time.Time{}, err
	}
	return found, now, nil
}

// requireCurrentTime rechecks a locked session using the database wall clock,
// not the time before a lock wait or the transaction start time.
func (found signIn) requireCurrentTime(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return time.Time{}, ErrUnavailable
	}
	if !now.Before(found.expiresAt) {
		return time.Time{}, ErrSignedOut
	}
	return now, nil
}

// refusal carries an audited refusal out of a rolled-back transaction.
type refusal struct {
	userID uuid.UUID
	stage  audit.UserEnrolmentStage
	reason audit.UserEnrolmentRefusal
	public error
}

func (refusal refusal) Error() string { return refusal.public.Error() }
func (refusal refusal) Unwrap() error { return refusal.public }

// act runs one download for a live page session: the session is locked, the
// person is admitted again, and a refusal is audited after the transaction
// rolls back.
func (service *Service) act(ctx context.Context, token string, stage audit.UserEnrolmentStage, before func(context.Context, pgx.Tx) error, run func(context.Context, pgx.Tx, signIn, time.Time) error) error {
	err := store.WithTx(ctx, service.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if before != nil {
			if err := before(ctx, tx); err != nil {
				return ErrUnavailable
			}
		}
		found, _, err := lockSignIn(ctx, tx, token)
		if err != nil {
			return err
		}
		reason, err := service.admit(ctx, tx, found.identity)
		if err != nil {
			return refusal{found.identity.UserID, stage, audit.UserEnrolmentUnavailable, ErrUnavailable}
		}
		current := func() (time.Time, error) {
			now, err := found.requireCurrentTime(ctx, tx)
			if err != nil {
				return time.Time{}, refusal{found.identity.UserID, stage, audit.UserEnrolmentUnavailable, err}
			}
			return now, nil
		}
		now, err := current()
		if err != nil {
			return err
		}
		if reason != "" {
			return refusal{found.identity.UserID, stage, reason, ErrRefused}
		}
		if err := run(ctx, tx, found, now); err != nil {
			return err
		}
		// A later issuance wait must not commit a challenge or capability,
		// or allow the caller to return an opened package.
		_, err = current()
		return err
	})
	var refused refusal
	if errors.As(err, &refused) {
		if auditErr := store.WithTx(ctx, service.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			now, err := store.DatabaseNow(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			return service.appendRefusal(ctx, tx, refused.userID, refused.stage, refused.reason, now)
		}); auditErr != nil {
			return ErrUnavailable
		}
		return refused.public
	}
	for _, known := range []error{ErrSignedOut, ErrRefused, ErrAlreadyIssued, ErrNotOffered} {
		if errors.Is(err, known) {
			return known
		}
	}
	if err != nil {
		return ErrUnavailable
	}
	return nil
}

// LinkRecipientTx reuses the portal's session and directory admission without
// spending its separate personal Mac profile offer. The link use is attributed
// to the recipient, but does not make them a custodian of the device.
func (service *Service) LinkRecipientTx(ctx context.Context, tx pgx.Tx, token string) (uuid.UUID, error) {
	found, _, err := lockSignIn(ctx, tx, token)
	if err != nil {
		return uuid.Nil, err
	}
	reason, err := service.admit(ctx, tx, found.identity)
	if err != nil {
		return uuid.Nil, ErrUnavailable
	}
	if _, err := found.requireCurrentTime(ctx, tx); err != nil {
		return uuid.Nil, err
	}
	if reason != "" {
		return uuid.Nil, enrolmentlife.RefuseLinkRecipient(found.identity.UserID, reason, ErrRefused)
	}
	return found.identity.UserID, nil
}

// IssueProfile issues the one enrolment profile of this sign-in and binds it to
// the person through the profile's SCEP challenge.
func (service *Service) IssueProfile(ctx context.Context, token string) ([]byte, error) {
	if service.config.Profiles == nil {
		return nil, ErrNotOffered
	}
	var profile enrolmentlife.UserProfile
	err := service.act(ctx, token, audit.UserEnrolmentStageProfile, service.config.Profiles.LockUserProfileIssuance, func(ctx context.Context, tx pgx.Tx, found signIn, now time.Time) error {
		if found.profileIssued {
			return refusal{found.identity.UserID, audit.UserEnrolmentStageProfile, audit.UserEnrolmentAlreadyIssued, ErrAlreadyIssued}
		}
		var err error
		if profile, err = service.config.Profiles.IssueUserProfileTx(ctx, tx, now.UTC()); err != nil {
			return refusal{found.identity.UserID, audit.UserEnrolmentStageProfile, audit.UserEnrolmentUnavailable, ErrUnavailable}
		}
		command, err := tx.Exec(ctx, `UPDATE user_enrolment_sign_ins SET profile_challenge_sha256 = $2, profile_issued_at = $3 WHERE id = $1 AND profile_challenge_sha256 IS NULL`, found.id, profile.ChallengeSHA256[:], now)
		if err != nil || command.RowsAffected() != 1 {
			return ErrUnavailable
		}
		entry, err := audit.NewUserEnrolmentProfileIssued(found.identity.UserID, found.id, now.UTC())
		if err != nil || service.config.Audit.Append(ctx, tx, entry) != nil {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil {
		clear(profile.Signed)
		return nil, err
	}
	return profile.Signed, nil
}

// IssueAgentSetup mints the one agent authorisation of this sign-in and answers
// the setup script that carries it to the person's Mac.
func (service *Service) IssueAgentSetup(ctx context.Context, token string) ([]byte, error) {
	if service.config.Agents == nil || service.config.Packages == nil {
		return nil, ErrNotOffered
	}
	var script []byte
	err := service.act(ctx, token, audit.UserEnrolmentStageAgent, nil, func(ctx context.Context, tx pgx.Tx, found signIn, _ time.Time) error {
		offered, err := service.config.Packages.InstallPackageInTx(ctx, tx)
		if err != nil {
			return agentPackageRefusal(found.identity.UserID, err)
		}
		now, err := found.requireCurrentTime(ctx, tx)
		if errors.Is(err, ErrSignedOut) {
			return refusal{found.identity.UserID, audit.UserEnrolmentStageAgent, audit.UserEnrolmentUnavailable, err}
		}
		if err != nil {
			return err
		}
		minted, err := service.config.Agents.MintForUserSignInTx(ctx, tx, endpoint.UserSignInMint{
			SignInID: found.id, UserID: found.identity.UserID, EndpointUpdateVariant: offered.Variant, Now: now.UTC(), ExpiresAt: now.UTC().Add(service.agentLifetime),
		})
		if errors.Is(err, endpoint.ErrPreauthorizedEnrollmentConflict) {
			return refusal{found.identity.UserID, audit.UserEnrolmentStageAgent, audit.UserEnrolmentAlreadyIssued, ErrAlreadyIssued}
		}
		if err != nil {
			return refusal{found.identity.UserID, audit.UserEnrolmentStageAgent, audit.UserEnrolmentUnavailable, ErrUnavailable}
		}
		script, err = agentSetupScript(service.config.AgentOrigin, minted, offered)
		return err
	})
	if err != nil {
		clear(script)
		return nil, err
	}
	return script, nil
}

// agentPackageRefusal retains the download response while recording only a
// closed audit reason, not storage details or package identifiers.
func agentPackageRefusal(userID uuid.UUID, err error) refusal {
	public := ErrUnavailable
	if errors.Is(err, update.ErrNotFound) {
		public = ErrNotOffered
	}
	return refusal{userID, audit.UserEnrolmentStageAgent, audit.UserEnrolmentUnavailable, public}
}

// OpenAgentPackage opens the agent package for a live page session. The fetch
// can take minutes, so no transaction is open during it, and the person and the
// offer are checked again before the bytes are handed over.
func (service *Service) OpenAgentPackage(ctx context.Context, token string) (update.PackageDownload, error) {
	if service.config.Agents == nil || service.config.Packages == nil {
		return update.PackageDownload{}, ErrNotOffered
	}
	var chosen update.InstallPackage
	if err := service.act(ctx, token, audit.UserEnrolmentStageAgent, nil, func(ctx context.Context, tx pgx.Tx, found signIn, _ time.Time) error {
		var err error
		if chosen, err = service.config.Packages.InstallPackageInTx(ctx, tx); err != nil {
			return agentPackageRefusal(found.identity.UserID, err)
		}
		return nil
	}); err != nil {
		return update.PackageDownload{}, err
	}
	download, fetchErr := service.config.Packages.OpenInstallPackage(ctx, chosen)
	err := service.act(ctx, token, audit.UserEnrolmentStageAgent, nil, func(ctx context.Context, tx pgx.Tx, found signIn, _ time.Time) error {
		offered, err := service.config.Packages.InstallPackageInTx(ctx, tx)
		if err == nil {
			err = fetchErr
		}
		if err == nil && offered != chosen {
			// Asking again fetches the release that replaced this one.
			err = update.ErrUnavailable
		}
		if err != nil {
			return agentPackageRefusal(found.identity.UserID, err)
		}
		return nil
	})
	if err != nil {
		if download.Body != nil {
			_ = download.Body.Close()
		}
		return update.PackageDownload{}, err
	}
	return download, nil
}

// SignOut ends the page session. An absent or ended one is already signed out.
func (service *Service) SignOut(ctx context.Context, token string) error {
	err := store.WithTx(ctx, service.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		found, now, err := lockSignIn(ctx, tx, token)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE user_enrolment_sign_ins SET ended_at = $2 WHERE id = $1 AND ended_at IS NULL`, found.id, now)
		return err
	})
	if err != nil && !errors.Is(err, ErrSignedOut) {
		return ErrUnavailable
	}
	return nil
}

// State is what the page shows.
type State struct {
	Open         bool
	Organisation runtimesettings.Organisation
	SignedIn     bool
	ExpiresAt    time.Time
	Profile      Offer
	// ProfileEnrolled confirms a current Mac enrolment from this sign-in's profile.
	ProfileEnrolled bool
	// ProfileExpired means the Mac never took the profile's one-use identity before its deadline.
	ProfileExpired bool
	Agent          Offer
	AgentVersion   string
}

// Offer says whether the page offers a download and whether this sign-in has
// already taken it.
type Offer struct {
	Offered bool
	Issued  bool
}

// Read answers the page's state for a session token, which may be empty.
func (service *Service) Read(ctx context.Context, token string) (State, error) {
	var state State
	err := ErrSignedOut
	if token != "" {
		err = store.WithTx(ctx, service.config.Pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			found, _, err := lockSignIn(ctx, tx, token)
			if err != nil {
				return err
			}
			// The same decision gates the saved contact and the offers. Do
			// not even read the contact until the active identity is locked.
			reason, err := service.admit(ctx, tx, found.identity)
			if err != nil {
				return err
			}
			if _, err := found.requireCurrentTime(ctx, tx); err != nil {
				return err
			}
			state.Open = reason != audit.UserEnrolmentPageOff
			if reason != "" {
				return ErrRefused
			}
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM preauthorized_enrollment_authorizations WHERE user_sign_in_id = $1)`, found.id).Scan(&state.Agent.Issued); err != nil {
				return ErrUnavailable
			}
			if _, err := found.requireCurrentTime(ctx, tx); err != nil {
				return err
			}
			organisation, err := service.config.Settings.OrganisationInTx(ctx, tx)
			if err != nil {
				return ErrUnavailable
			}
			if _, err := found.requireCurrentTime(ctx, tx); err != nil {
				return err
			}
			state.Organisation = organisation
			state.SignedIn, state.ExpiresAt, state.Profile.Issued = true, found.expiresAt.UTC(), found.profileIssued
			state.Profile.Offered = service.config.Profiles != nil
			if found.profileIssued {
				state.ProfileEnrolled, state.ProfileExpired, err = profileProgress(ctx, tx, found.id)
				if err != nil {
					return err
				}
			}
			if service.config.Agents != nil && service.config.Packages != nil {
				offered, err := service.config.Packages.InstallPackageInTx(ctx, tx)
				switch {
				case err == nil:
					state.Agent.Offered, state.AgentVersion = true, offered.Version
				case errors.Is(err, update.ErrNotFound):
					// No eligible package is published.
				case errors.Is(err, update.ErrUnavailable) && (state.Profile.Offered || state.Profile.Issued):
					// The agent offer is optional when the Mac can still enrol
					// or check its profile. The final clock read and commit
					// still reject an expired session or a failed transaction.
				default:
					return ErrUnavailable
				}
			}
			_, err = found.requireCurrentTime(ctx, tx)
			return err
		})
	}
	switch {
	case errors.Is(err, ErrSignedOut):
		// No session means there is no group admission decision to make.
		state = State{}
		state.Open, err = service.EnrolmentOpen(ctx)
		if err != nil {
			return State{}, ErrUnavailable
		}
		return state, nil
	case errors.Is(err, ErrRefused):
		return state, nil
	case err != nil:
		return State{}, ErrUnavailable
	}
	return state, nil
}

// profileProgress follows this sign-in's one-use profile challenge. A download
// or Authenticate alone does not enable enrolment. The deadline only matters
// for an unspent challenge, not an identity the Mac already obtained.
// Never choose between channels, infer a match from inventory, or expose an ID.
func profileProgress(ctx context.Context, tx pgx.Tx, signInID uuid.UUID) (enrolled, expired bool, err error) {
	err = tx.QueryRow(ctx, `WITH matched_channels AS (
		SELECT DISTINCT association.device_channel_id
		FROM user_enrolment_sign_ins AS sign_in
		JOIN mdm_issued_profile_identities AS issued ON issued.challenge_sha256 = sign_in.profile_challenge_sha256
		JOIN mdm_certificate_auth_associations AS association USING (certificate_sha256)
		JOIN mdm_scep_identities AS cert ON cert.certificate_sha256 = association.certificate_sha256
			AND cert.device_channel_id = association.device_channel_id
		WHERE sign_in.id = $1 AND cert.revoked_at IS NULL AND cert.expires_at > clock_timestamp()
	)
	SELECT (SELECT count(*) = 1 FROM matched_channels) AND EXISTS (
		SELECT 1 FROM matched_channels AS matched
		JOIN mdm_devices AS mac USING (device_channel_id)
		JOIN mdm_enrolments AS enrolment USING (device_channel_id)
		JOIN mdm_issued_access_rights AS rights ON rights.enrolment_id = enrolment.id
		WHERE mac.platform = 'macos' AND enrolment.enrolment_type = 'device'
			AND enrolment.enabled AND NOT enrolment.checked_out
			AND (SELECT count(*) FROM mdm_certificate_auth_associations WHERE device_channel_id = matched.device_channel_id) = 1
			AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels WHERE device_channel_id = matched.device_channel_id)
	), EXISTS (
		SELECT 1 FROM user_enrolment_sign_ins AS sign_in
		JOIN mdm_scep_challenges AS challenge ON challenge.digest = sign_in.profile_challenge_sha256
		WHERE sign_in.id = $1 AND challenge.consumed_at IS NULL AND challenge.expires_at <= clock_timestamp()
	)`, signInID).Scan(&enrolled, &expired)
	if err != nil {
		return false, false, ErrUnavailable
	}
	return enrolled, expired && !enrolled, nil
}
