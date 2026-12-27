package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
	"unicode/utf8"

	coreoidc "github.com/coreos/go-oidc/v3/oidc"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/oidcdb"
	"golang.org/x/oauth2"
)

// ClientBinding is process-owned OIDC configuration. Every ceremony requires
// the persisted connection to match all three values exactly.
type ClientBinding struct {
	Issuer      string
	ClientID    string
	RedirectURI string
}

// AuthorizationRequest contains the browser-facing initiation result. The
// integration must place BrowserCorrelation in a Secure, HttpOnly, SameSite=Lax
// callback cookie; it must never put it in the authorization URL.
type AuthorizationRequest struct {
	URL                string
	BrowserCorrelation string `json:"-"`
	// AttemptRef selects a step-up attempt for cancellation. It grants no authority.
	AttemptRef uuid.UUID `json:"-"`
}

// GeneralSession is the minimum result the HTTP integration needs to install
// a browser session after the enclosing identity transaction commits.
type GeneralSession struct {
	ID                uuid.UUID
	UserID            uuid.UUID
	SessionToken      []byte
	CSRFToken         []byte
	AbsoluteExpiresAt time.Time
}

// GeneralSessionMinter is intentionally transaction-bound. The auth package
// remains the sole owner of session SQL, digests, lifetimes, and credentials.
type GeneralSessionMinter interface {
	MintGeneralSession(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) (GeneralSession, error)
}

type AuthorizationStartAdmission interface {
	AdmitOIDCAuthorizationStart(context.Context, pgx.Tx) error
}

// ServiceConfig contains only unmounted domain dependencies. Client secrets
// remain reference-resolved and session minting remains owned by auth.
type ServiceConfig struct {
	Pool                *pgxpool.Pool
	Binding             ClientBinding
	AttemptKeyReference string
	AttemptKeyCustody   AttemptKeyCustody
	Random              io.Reader
	HTTPClient          *http.Client
	SecretResolver      ClientSecretResolver
	SessionMinter       GeneralSessionMinter
	Auditor             audit.Appender
	Admission           AuthorizationStartAdmission
	// StartupBinding is set only by the startup-bound composition. It enables
	// the configured emergency Owner and the stale-binding refusal (#1666).
	StartupBinding *StartupBinding
	// ContactCipher is optional and read only with StartupBinding set: it
	// seals verified report contacts at sign-in (contact_projection.go).
	ContactCipher *brewcrypto.TxCipherFactory
}

type Service struct {
	pool                *pgxpool.Pool
	binding             ClientBinding
	attemptKeyReference string
	attemptKeyCustody   AttemptKeyCustody
	random              io.Reader
	httpClient          *http.Client
	secretResolver      ClientSecretResolver
	sessionMinter       GeneralSessionMinter
	auditor             audit.Appender
	admission           AuthorizationStartAdmission
	startupBinding      *StartupBinding
	contactCipher       *brewcrypto.TxCipherFactory
	randomMu            sync.Mutex
	remoteKeySetMu      sync.Mutex
	remoteKeySet        cachedRemoteKeySet

	// Fixture-only, configured by package tests before use with a bounded
	// ceremony context. No production constructor or composition sets it.
	fixtureDisplayCipher *brewcrypto.TxCipherFactory
}

type cachedRemoteKeySet struct {
	issuer       string
	jwksURI      string
	configDigest [sha256.Size]byte
	keySet       *coreoidc.RemoteKeySet
}

func NewService(config ServiceConfig) *Service {
	return &Service{
		pool: config.Pool, binding: config.Binding,
		attemptKeyReference: config.AttemptKeyReference, attemptKeyCustody: config.AttemptKeyCustody,
		random: config.Random, httpClient: config.HTTPClient,
		secretResolver: config.SecretResolver, sessionMinter: config.SessionMinter,
		auditor: config.Auditor, admission: config.Admission, startupBinding: config.StartupBinding,
		contactCipher: config.ContactCipher,
	}
}

// BeginAuthorization is the public start ceremony. It keeps returning one
// indistinguishable error and reports the exact refusing branch to the server
// log on the way out.
func (service *Service) BeginAuthorization(ctx context.Context) (AuthorizationRequest, error) {
	request, err := service.beginAuthorization(ctx)
	if err == nil {
		return request, nil
	}
	reportAuthenticationFailure(ctx, obs.RouteOIDCStart, err, obs.CauseUnclassifiedInitiationFailure)
	if errors.Is(err, ErrAdmissionExhausted) {
		return AuthorizationRequest{}, ErrAdmissionExhausted
	}
	return AuthorizationRequest{}, ErrUnavailable
}

func (service *Service) beginAuthorization(ctx context.Context) (AuthorizationRequest, error) {
	kind := signInAttempt()
	kind.everydaySignIn = true
	if service.startupBinding != nil && service.contactCipher != nil {
		// Ask for optional People details and the existing report contact.
		// A provider that releases neither still signs the person in.
		kind.scopes = []string{"profile", "email"}
	}
	return service.beginAttempt(ctx, kind)
}

// attemptKind is what separates a sign-in attempt from an identity-provider
// step-up attempt (#1550 AC6): the domains its state and browser correlation
// digests use, the scopes beside openid, the extra authorization request
// parameters, and a check that runs inside the attempt transaction before
// anything is persisted.
type attemptKind struct {
	stateDigest       func(string) [sha256.Size]byte
	correlationDigest func(string) [sha256.Size]byte
	scopes            []string
	parameters        []oauth2.AuthCodeOption
	// redirectURI is only for a separate, domain-bound browser ceremony. The
	// persisted connection and its digest always retain the console redirect.
	redirectURI     string
	stepUpSessionID uuid.UUID
	everydaySignIn  bool
	// admit checks a step-up's session and answers the proof generation the
	// attempt starts under; a sign-in attempt has none.
	admit func(context.Context, pgx.Tx, pgtype.UUID, time.Time) (*int64, error)
}

func signInAttempt() attemptKind {
	return attemptKind{stateDigest: digestState, correlationDigest: digestBrowserCorrelation}
}

func (service *Service) beginAttempt(ctx context.Context, kind attemptKind) (AuthorizationRequest, error) {
	if !service.validInitiationDependencies() {
		return AuthorizationRequest{}, unavailable(obs.CauseInitiationDependenciesIncomplete)
	}
	attemptKey, err := resolveAttemptKey(ctx, service.attemptKeyCustody, service.attemptKeyReference)
	if err != nil {
		return AuthorizationRequest{}, unavailable(obs.CauseAttemptKeyUnresolvable)
	}
	defer clear(attemptKey)
	limits := DefaultLimits()
	var request AuthorizationRequest
	var admissionErr error
	err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := service.admission.AdmitOIDCAuthorizationStart(ctx, tx); err != nil {
			admissionErr = err
			return nil
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return unavailable(obs.CauseDatabaseClockUnreadable)
		}
		connectionRow, err := oidcdb.New(tx).GetActiveOIDCConnectionForAuthorization(ctx)
		if err != nil {
			return unavailable(obs.CauseActiveConnectionUnreadable)
		}
		authority, err := loadPersistedConnectionAuthority(ctx, tx, connectionRow.ID)
		if err != nil {
			return err
		}
		connection, err := service.boundConnection(connectionRow, authority)
		if err != nil {
			return err
		}
		if err := service.requireCurrentStartupBinding(ctx, tx, uuid.UUID(connectionRow.ID.Bytes)); err != nil {
			return err
		}
		// The attempt records the emergency generation it starts under, so a
		// later change to the emergency authority makes it obsolete (#1666).
		var emergencyGeneration *int64
		if err := tx.QueryRow(ctx, `SELECT generation FROM oidc_emergency_selectors WHERE connection_id = $1`, connectionRow.ID).Scan(&emergencyGeneration); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return unavailable(obs.CauseActiveConnectionUnreadable)
		}
		var proofGeneration *int64
		if kind.admit != nil {
			if proofGeneration, err = kind.admit(ctx, tx, connectionRow.ID, now); err != nil {
				return err
			}
		}
		instanceID, err := loadInstanceIdentity(ctx, tx)
		if err != nil {
			return err
		}

		service.randomMu.Lock()
		state, stateErr := generatePresentedSecret(service.random, limits.StateBytes)
		browserCorrelation, browserCorrelationErr := generatePresentedSecret(service.random, limits.StateBytes)
		if stateErr == nil && browserCorrelationErr == nil && sameSecretString(state, browserCorrelation) {
			browserCorrelationErr = ErrUnavailable
		}
		nonce, nonceErr := generatePresentedSecret(service.random, limits.NonceBytes)
		verifier, verifierErr := generateCodeVerifier(service.random, limits.CodeVerifierMinimumASCIIBytes)
		stateDigest := kind.stateDigest(state)
		browserCorrelationDigest := kind.correlationDigest(browserCorrelation)
		sealedNonce, sealNonceErr := sealAttemptSecret(service.random, attemptKey, instanceID, stateDigest, attemptPurposeNonce, []byte(nonce))
		sealedVerifier, sealVerifierErr := sealAttemptSecret(service.random, attemptKey, instanceID, stateDigest, attemptPurposeCodeVerifier, []byte(verifier))
		service.randomMu.Unlock()
		if errors.Join(stateErr, browserCorrelationErr, nonceErr, verifierErr, sealNonceErr, sealVerifierErr) != nil {
			return unavailable(obs.CauseAuthorizationSecretGenerationFailed)
		}

		attemptID, err := insertAuthorizationAttempt(ctx, tx, connectionRow.ID, connection, stateDigest, browserCorrelationDigest,
			sealedNonce, sealedVerifier, now.Add(limits.AuthorizationAttemptLifetime), emergencyGeneration, proofGeneration, kind.stepUpSessionID)
		if err != nil || !attemptID.Valid {
			return unavailable(obs.CauseAttemptPersistFailed)
		}
		scopes := append([]string{"openid"}, kind.scopes...)
		if kind.everydaySignIn && service.startupBinding != nil && service.contactCipher == nil && service.startupBinding.trust.initialOwnerEmail() != "" {
			var pending bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM oidc_first_owner_install
WHERE singleton AND state = 'pending' AND connection_id = $1)`, connectionRow.ID).Scan(&pending); err != nil {
				return unavailable(obs.CauseActiveConnectionUnreadable)
			}
			if pending {
				scopes = append(scopes, "email")
			}
		}
		config := oauth2.Config{
			ClientID: connection.ClientID, RedirectURL: kind.redirectFor(connection),
			Endpoint: oauth2.Endpoint{AuthURL: connection.AuthorizationEndpoint, TokenURL: connection.TokenEndpoint},
			Scopes:   scopes,
		}
		parameters := append([]oauth2.AuthCodeOption{oauth2.SetAuthURLParam("nonce", nonce), oauth2.S256ChallengeOption(verifier)}, kind.parameters...)
		request.URL = config.AuthCodeURL(state, parameters...)
		request.BrowserCorrelation = browserCorrelation
		if kind.stepUpSessionID != uuid.Nil {
			request.AttemptRef = uuid.UUID(attemptID.Bytes)
		}
		return nil
	})
	if err != nil {
		return AuthorizationRequest{}, err
	}
	if admissionErr != nil {
		if errors.Is(admissionErr, ErrAdmissionExhausted) {
			return AuthorizationRequest{}, admissionExhausted()
		}
		return AuthorizationRequest{}, unavailable(obs.CauseAdmissionCheckFailed)
	}
	return request, nil
}

type claimedAuthorization struct {
	attemptID uuid.UUID
	// startedAt is when the attempt was created, from PostgreSQL.
	startedAt    time.Time
	connectionID uuid.UUID
	connection   Connection
	instanceID   []byte
	nonce        sealedAttemptSecret
	verifier     sealedAttemptSecret
	// emergencyGeneration is the emergency generation current when the
	// attempt began; nil when no emergency selector existed.
	emergencyGeneration *int64
	// stepUpProofGeneration is the session proof generation a step-up began
	// under; nil for a sign-in attempt.
	stepUpProofGeneration *int64
}

// CompleteAuthorization claims the state before any provider call, verifies
// the returned ID token inside this package, then resolves identity, mints the
// general session and appends authentication audit in one transaction. Every
// public failure is deliberately indistinguishable.
func (service *Service) CompleteAuthorization(ctx context.Context, state, code, browserCorrelation string) (GeneralSession, error) {
	session, err := service.completeAuthorization(ctx, state, code, browserCorrelation)
	if err == nil {
		return session, nil
	}
	reportAuthenticationFailure(ctx, obs.RouteOIDCCallback, err, obs.CauseUnclassifiedCompletionFailure)
	return GeneralSession{}, ErrUnavailable
}

func (service *Service) completeAuthorization(ctx context.Context, state, code, browserCorrelation string) (GeneralSession, error) {
	claimed, verified, err := service.exchangeAttempt(ctx, signInAttempt(), state, code, browserCorrelation)
	if err != nil {
		return GeneralSession{}, err
	}
	// The reserved emergency subject is resolved before optional display
	// handling, which never decides its admission (#1666).
	reserved, err := service.reservedSubject(ctx, claimed.connectionID, verified.identity)
	if err != nil {
		return GeneralSession{}, err
	}
	if reserved {
		return service.completeEmergency(ctx, claimed, verified, service.prepareEmergencyDisplay(ctx, claimed, verified), uuid.Nil)
	}
	if session, granted, err := service.completeFirstOwner(ctx, claimed, verified); err != nil || granted {
		return session, err
	}
	display, err := service.prepareOIDCDisplay(ctx, claimed, verified)
	if err != nil {
		return GeneralSession{}, err
	}
	session, err := service.completeIdentity(ctx, claimed.connectionID, claimed.connection, verified, display)
	if err != nil {
		return GeneralSession{}, err
	}
	return session, nil
}

// exchangeAttempt claims the attempt of this kind before any provider call,
// redeems the code and verifies the ID token. It is shared by sign-in and
// identity-provider step-up.
func (service *Service) exchangeAttempt(ctx context.Context, kind attemptKind, state, code, browserCorrelation string) (claimedAuthorization, verifiedIdentity, error) {
	if !service.validCompletionDependencies() {
		return claimedAuthorization{}, verifiedIdentity{}, unavailable(obs.CauseCompletionDependenciesIncomplete)
	}
	if code == "" {
		return claimedAuthorization{}, verifiedIdentity{}, unavailable(obs.CauseAuthorizationCodeMissing)
	}
	limits := DefaultLimits()
	if _, err := parsePresentedSecret(state, limits.StateBytes); err != nil {
		return claimedAuthorization{}, verifiedIdentity{}, unavailable(obs.CauseStateParameterMalformed)
	}
	stateDigest := kind.stateDigest(state)
	if _, err := parsePresentedSecret(browserCorrelation, limits.StateBytes); err != nil {
		return claimedAuthorization{}, verifiedIdentity{}, unavailable(obs.CauseBrowserCorrelationMalformed)
	}
	browserCorrelationDigest := kind.correlationDigest(browserCorrelation)
	claimed, err := service.claimAuthorization(ctx, kind.stepUpSessionID, stateDigest, browserCorrelationDigest)
	if err != nil {
		return claimedAuthorization{}, verifiedIdentity{}, err
	}
	verified, err := service.redeemClaim(ctx, claimed, stateDigest, code, kind.redirectFor(claimed.connection))
	return claimed, verified, err
}

func (kind attemptKind) redirectFor(connection Connection) string {
	if kind.redirectURI != "" {
		return kind.redirectURI
	}
	return connection.RedirectURI
}

func (service *Service) redeemClaim(ctx context.Context, claimed claimedAuthorization, stateDigest [sha256.Size]byte, code, redirectURI string) (verifiedIdentity, error) {
	limits := DefaultLimits()
	attemptKey, err := resolveAttemptKey(ctx, service.attemptKeyCustody, service.attemptKeyReference)
	if err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseAttemptKeyUnresolvable)
	}
	defer clear(attemptKey)
	nonce, err := openAttemptSecret(attemptKey, claimed.instanceID, stateDigest, attemptPurposeNonce, claimed.nonce)
	if err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseNonceUnsealFailed)
	}
	defer clear(nonce)
	verifier, err := openAttemptSecret(attemptKey, claimed.instanceID, stateDigest, attemptPurposeCodeVerifier, claimed.verifier)
	if err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseCodeVerifierUnsealFailed)
	}
	defer clear(verifier)
	if len(verifier) < limits.CodeVerifierMinimumASCIIBytes || len(verifier) > limits.CodeVerifierMaximumASCIIBytes {
		return verifiedIdentity{}, unavailable(obs.CauseCodeVerifierLengthInvalid)
	}
	clientSecret, err := resolveClientSecret(ctx, service.secretResolver, ClientSecretBinding{
		Reference: claimed.connection.ClientSecretReference, VersionLocator: claimed.connection.ClientSecretVersionLocator,
	})
	if err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseClientSecretUnresolvable)
	}
	defer clear(clientSecret)
	authStyle, err := tokenEndpointOAuthAuthStyle(claimed.connection.TokenEndpointAuthMethod)
	if err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseTokenEndpointAuthMethodUnsupported)
	}
	oauthConfig := oauth2.Config{
		ClientID: claimed.connection.ClientID, ClientSecret: string(clientSecret),
		RedirectURL: redirectURI, Scopes: []string{coreoidc.ScopeOpenID},
		Endpoint: oauth2.Endpoint{
			TokenURL:  claimed.connection.TokenEndpoint,
			AuthStyle: authStyle,
		},
	}
	providerClient, err := service.providerHTTPClient(claimed.connection)
	if err != nil {
		return verifiedIdentity{}, err
	}
	providerContext := coreoidc.ClientContext(ctx, providerClient)
	tokens, err := oauthConfig.Exchange(providerContext, code, oauth2.VerifierOption(string(verifier)))
	if err != nil {
		return verifiedIdentity{}, tokenExchangeFailure(err)
	}
	if tokens == nil {
		return verifiedIdentity{}, unavailable(obs.CauseTokenResponseEmpty)
	}
	rawIDToken, ok := tokens.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return verifiedIdentity{}, unavailable(obs.CauseIDTokenMissing)
	}
	verificationNow, err := service.databaseNow(ctx)
	if err != nil {
		return verifiedIdentity{}, unavailable(obs.CauseDatabaseClockUnreadable)
	}
	return service.verifyIDToken(providerContext, claimed.connection, string(nonce), rawIDToken, verificationNow)
}

func (service *Service) cachedRemoteKeySet(connection Connection) (*coreoidc.RemoteKeySet, error) {
	if service == nil || service.httpClient == nil || !validVerificationConnection(connection) {
		return nil, unavailable(obs.CauseProviderKeySetUnavailable)
	}
	service.remoteKeySetMu.Lock()
	defer service.remoteKeySetMu.Unlock()
	if service.remoteKeySet.keySet != nil && service.remoteKeySet.issuer == connection.Issuer && service.remoteKeySet.jwksURI == connection.JWKSURI &&
		subtle.ConstantTimeCompare(service.remoteKeySet.configDigest[:], connection.ConfigDigest[:]) == 1 {
		return service.remoteKeySet.keySet, nil
	}
	providerClient, err := service.providerHTTPClient(connection)
	if err != nil {
		return nil, err
	}
	keySetContext := coreoidc.ClientContext(context.Background(), providerClient)
	keySet := coreoidc.NewRemoteKeySet(keySetContext, connection.JWKSURI)
	service.remoteKeySet = cachedRemoteKeySet{issuer: connection.Issuer, jwksURI: connection.JWKSURI, configDigest: connection.ConfigDigest, keySet: keySet}
	return keySet, nil
}

func (service *Service) claimAuthorization(ctx context.Context, stepUpSessionID uuid.UUID, stateDigest, browserCorrelationDigest [sha256.Size]byte) (claimedAuthorization, error) {
	var claimed claimedAuthorization
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Claim and settlement both take connection before attempt. The
		// subquery only locates the connection; the claim rechecks the binding.
		var connectionID pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM oidc_connections
WHERE id = (SELECT connection_id FROM oidc_authorization_attempts WHERE state_digest = $1)
FOR UPDATE`, stateDigest[:]).Scan(&connectionID); err != nil || !connectionID.Valid {
			return unavailable(obs.CauseAttemptNotFound)
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return unavailable(obs.CauseDatabaseClockUnreadable)
		}
		row, err := oidcdb.New(tx).GetOIDCAuthorizationAttemptForCompletion(ctx, oidcdb.GetOIDCAuthorizationAttemptForCompletionParams{
			StateDigest: stateDigest[:], Now: pgtype.Timestamptz{Time: now, Valid: true},
		})
		if err != nil || !row.ID.Valid || row.ConnectionID != connectionID {
			return unavailable(obs.CauseAttemptNotFound)
		}
		if len(row.BrowserCorrelationDigest) != sha256.Size || subtle.ConstantTimeCompare(row.BrowserCorrelationDigest, browserCorrelationDigest[:]) != 1 {
			return unavailable(obs.CauseBrowserCorrelationMismatch)
		}
		authority, err := loadPersistedConnectionAuthority(ctx, tx, row.ConnectionID)
		if err != nil {
			return err
		}
		connection, err := service.boundClaimedConnection(row, authority)
		if err != nil {
			return err
		}
		var startedAt time.Time
		var emergencyGeneration, stepUpProofGeneration *int64
		var boundSession pgtype.UUID
		if err := tx.QueryRow(ctx, `SELECT created_at, emergency_generation, step_up_proof_generation, step_up_session_id FROM oidc_authorization_attempts WHERE id = $1`, row.ID).Scan(&startedAt, &emergencyGeneration, &stepUpProofGeneration, &boundSession); err != nil {
			return unavailable(obs.CauseAttemptNotFound)
		}
		if boundSession.Valid != (stepUpSessionID != uuid.Nil) || boundSession.Valid && uuid.UUID(boundSession.Bytes) != stepUpSessionID {
			return unavailable(obs.CauseAttemptNotFound)
		}
		attemptBinding, err := loadAuthorizationAttemptBinding(ctx, tx, row.ID)
		if err != nil || !sameConnectionConfigBinding(connection, attemptBinding) {
			return unavailable(obs.CauseAttemptConnectionConfigDrift)
		}
		instanceID, err := loadInstanceIdentity(ctx, tx)
		if err != nil {
			return err
		}
		consumed, err := oidcdb.New(tx).ConsumeOIDCAuthorizationAttempt(ctx, oidcdb.ConsumeOIDCAuthorizationAttemptParams{
			ConsumedAt: pgtype.Timestamptz{Time: now, Valid: true}, ID: row.ID,
		})
		if err != nil || consumed != 1 {
			return unavailable(obs.CauseAttemptConsumeFailed)
		}
		claimed = claimedAuthorization{
			attemptID:    uuid.UUID(row.ID.Bytes),
			startedAt:    startedAt.UTC(),
			connectionID: uuid.UUID(row.ConnectionID.Bytes), connection: connection,
			instanceID:          instanceID,
			emergencyGeneration: emergencyGeneration, stepUpProofGeneration: stepUpProofGeneration,
			nonce:    sealedAttemptSecret{Nonce: row.NonceNonce, Ciphertext: row.NonceCiphertext, Tag: row.NonceTag},
			verifier: sealedAttemptSecret{Nonce: row.CodeVerifierNonce, Ciphertext: row.CodeVerifierCiphertext, Tag: row.CodeVerifierTag},
		}
		return nil
	})
	return claimed, err
}

func (service *Service) completeIdentity(ctx context.Context, connectionID uuid.UUID, expected Connection, verified verifiedIdentity, display *preparedOIDCDisplay) (GeneralSession, error) {
	var session GeneralSession
	contact := service.prepareContact(ctx, verified, true)
	// noRole: the identity is known and active but its user holds no console
	// role. The transaction still commits, so a just-in-time user and its
	// identity persist for a later role assignment (SCIM correlates only an
	// existing identity), and the sign-in is then refused without a session.
	noRole := false
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// Access edits lock the assigner before the recipient. First use
		// discovers the assigner from the locked recipient, so take their
		// common outer lock before either row (and before the connection).
		// Only read the binding and pending assignment after that wait.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return unavailable(obs.CauseIdentityLookupFailed)
		}
		var candidate *displayIdentityCandidate
		if display != nil {
			if err := display.lockEnvelope(ctx, tx); err != nil {
				return err
			}
			candidate = &display.candidate
		}
		identity, err := lockOIDCIdentityForSignIn(ctx, tx, connectionID, expected, verified.identity, candidate, service.startupBinding != nil, service.pendingEmailClaim(verified))
		if err != nil {
			return err
		}
		if err := service.requireCurrentStartupBinding(ctx, tx, connectionID); err != nil {
			return err
		}
		var assignments []uuid.UUID
		if identity.hasRole {
			assignments, err = pendingRoleUses(ctx, tx, connectionID, identity)
			if err != nil {
				return err
			}
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return unavailable(obs.CauseDatabaseClockUnreadable)
		}
		if !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
			return unavailable(obs.CauseIDTokenExpiredAtMint)
		}
		if !identity.hasRole {
			noRole = true
			return nil
		}
		session, err = service.sessionMinter.MintGeneralSession(ctx, tx, identity.userID, identity.identityID)
		if err != nil || session.ID == uuid.Nil || session.UserID != identity.userID || len(session.SessionToken) == 0 || len(session.CSRFToken) == 0 {
			return unavailable(obs.CauseSessionMintFailed)
		}
		if service.startupBinding != nil {
			if err := startWithoutElevation(ctx, tx, session, now); err != nil {
				return err
			}
		}
		service.projectDisplay(ctx, tx, connectionID, identity, verified)
		service.projectContact(ctx, tx, identity, contact)
		if display != nil {
			if err := display.replace(ctx, tx, identity); err != nil {
				return err
			}
		}
		entry, err := audit.NewUserAuthenticated(identity.userID.String())
		if err != nil {
			return unavailable(obs.CauseAuditEntryInvalid)
		}
		if err := service.auditor.Append(ctx, tx, entry); err != nil {
			return unavailable(obs.CauseAuditAppendFailed)
		}
		for _, assignment := range assignments {
			if err := service.recordRoleUse(ctx, tx, identity, assignment); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		clear(session.SessionToken)
		clear(session.CSRFToken)
		return GeneralSession{}, err
	}
	if noRole {
		// Reported as an inactive user: no new cause enters the closed
		// authentication vocabulary.
		return GeneralSession{}, unavailable(obs.CauseUserInactive)
	}
	return session, err
}

type lockedOIDCIdentity struct {
	identityID uuid.UUID
	userID     uuid.UUID
	boundEmail bool // this transaction consumed the verified pending selector
	// hasRole is false for a user with no console role, who gets no session.
	hasRole bool
}

func lockOIDCIdentityForLogin(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, expected Connection, identity Identity, candidate *displayIdentityCandidate, startupBound bool) (lockedOIDCIdentity, error) {
	return lockOIDCIdentityForSignIn(ctx, tx, connectionID, expected, identity, candidate, startupBound, nil)
}

func lockOIDCIdentityForSignIn(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, expected Connection, identity Identity, candidate *displayIdentityCandidate, startupBound bool, email *pendingEmailClaim) (lockedOIDCIdentity, error) {
	if tx == nil || connectionID == uuid.Nil || identity.Issuer == "" || identity.Subject == "" || !validPersistedConnectionConfig(expected) {
		return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityInputsInvalid)
	}
	current, err := lockCurrentConnectionConfig(ctx, tx, connectionID)
	if err != nil || !sameConnectionConfig(current, expected) || current.Issuer != identity.Issuer {
		return lockedOIDCIdentity{}, unavailable(obs.CauseConnectionConfigDrift)
	}
	if err := refuseReservedSubjectTx(ctx, tx, connectionID, identity); err != nil {
		return lockedOIDCIdentity{}, err
	}
	var identityID, userID pgtype.UUID
	if candidate == nil {
		err = tx.QueryRow(ctx, `
SELECT id, user_id
FROM oidc_identities
WHERE connection_id = $1 AND issuer = $2 AND subject = $3 AND state = 'active'
FOR UPDATE`, connectionID, identity.Issuer, identity.Subject).Scan(&identityID, &userID)
	} else {
		identityID, userID, err = candidate.lockIdentity(ctx, tx, connectionID, identity)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		if startupBound {
			if assigned, found, err := email.consume(ctx, tx, connectionID, identity); err != nil || found {
				return assigned, err
			}
			// Without a pending grant, an unknown subject needs JIT admission.
			// The policy is read under its lock (#1667, OIDC provisioning).
			if err := admitUnknownSubject(ctx, tx, connectionID, identity); err != nil {
				return lockedOIDCIdentity{}, err
			}
		} else if !current.JITEnabled {
			return lockedOIDCIdentity{}, unavailable(obs.CauseJITProvisioningDisabled)
		}
		if candidate != nil && !candidate.jit {
			return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityLookupFailed)
		}
		// Outside startup-bound admission a JIT user gets no console role.
		// Access then needs an explicit assignment (an Owner's role change, or a
		// SCIM group mapping). Both paths do the same. Only the fixture supplies
		// the IDs already bound into the sealed snapshot.
		if candidate == nil {
			if err := insertJITUser(ctx, tx, uuid.Nil, startupBound).Scan(&userID); err != nil || !userID.Valid {
				return lockedOIDCIdentity{}, unavailable(obs.CauseUserProvisioningFailed)
			}
			if err := tx.QueryRow(ctx, `
INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
VALUES ($1, $2, $3, $4)
RETURNING id`, connectionID, identity.Issuer, identity.Subject, userID).Scan(&identityID); err != nil || !identityID.Valid {
				return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityProvisioningFailed)
			}
		} else {
			identityID, userID, err = candidate.insertJIT(ctx, tx, connectionID, identity, startupBound)
			if err != nil {
				return lockedOIDCIdentity{}, err
			}
		}
	} else if err != nil || !identityID.Valid || !userID.Valid {
		return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityLookupFailed)
	}
	var lockedUserID pgtype.UUID
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE id = $1 AND state = 'active' AND removed_at IS NULL FOR UPDATE`, userID).Scan(&lockedUserID)
	if errors.Is(err, pgx.ErrNoRows) {
		// The locked identity has a foreign key to this user. A successful
		// lookup with no active row means the known account is inactive.
		return lockedOIDCIdentity{}, confirmedLoginRefusal{unavailable(obs.CauseUserInactive)}
	}
	if err != nil || !lockedUserID.Valid {
		return lockedOIDCIdentity{}, unavailable(obs.CauseUserInactive)
	}
	hasRole, err := hasAssignment(ctx, tx, uuid.UUID(lockedUserID.Bytes))
	if err != nil {
		return lockedOIDCIdentity{}, unavailable(obs.CauseIdentityLookupFailed)
	}
	return lockedOIDCIdentity{identityID: uuid.UUID(identityID.Bytes), userID: uuid.UUID(lockedUserID.Bytes), hasRole: hasRole}, nil
}

// Read after acquiring the user lock: a writer that held it may have removed
// the assignment without updating the user row itself.
func hasAssignment(ctx context.Context, tx pgx.Tx, user uuid.UUID) (bool, error) {
	var assigned bool
	err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT FROM access_assignments WHERE user_id=$1)`, user).Scan(&assigned)
	return assigned, err
}

func (service *Service) databaseNow(ctx context.Context) (time.Time, error) {
	var now time.Time
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		now, err = storepkg.DatabaseNow(ctx, tx)
		return err
	})
	return now, err
}

func (service *Service) validInitiationDependencies() bool {
	if service == nil || service.pool == nil || service.random == nil || service.admission == nil || !DefaultLimits().Valid() || service.attemptKeyCustody == nil || !validAttemptKeyReference(service.attemptKeyReference) {
		return false
	}
	return validBinding(service.binding)
}

func (service *Service) validCompletionDependencies() bool {
	return service.validInitiationDependencies() && service.httpClient != nil &&
		service.secretResolver != nil && service.sessionMinter != nil && service.auditor != nil
}

func (service *Service) boundConnection(row oidcdb.GetActiveOIDCConnectionForAuthorizationRow, authority persistedConnectionAuthority) (Connection, error) {
	if !row.ID.Valid {
		return Connection{}, unavailable(obs.CauseActiveConnectionUnreadable)
	}
	connection := Connection{
		Issuer: row.Issuer, ClientID: row.ClientID, ClientSecretReference: row.ClientSecretReference,
		ClientSecretVersionLocator: authority.secretVersionLocator,
		RedirectURI:                row.RedirectUri, DiscoveryDocumentURI: row.DiscoveryDocumentUri,
		AuthorizationEndpoint: row.AuthorizationEndpoint,
		TokenEndpoint:         row.TokenEndpoint, TokenEndpointAuthMethod: authority.authMethod,
		JWKSURI: row.JwksUri, JITEnabled: row.JitEnabled,
		ConfigRevision: authority.revision, ConfigDigest: authority.digest,
	}
	if len(row.DiscoveryDocumentDigest) != sha256.Size {
		return Connection{}, unavailable(obs.CauseActiveConnectionUnreadable)
	}
	copy(connection.DiscoveryDocumentDigest[:], row.DiscoveryDocumentDigest)
	if connection.Issuer != service.binding.Issuer || connection.ClientID != service.binding.ClientID || connection.RedirectURI != service.binding.RedirectURI || !validConnection(connection) {
		return Connection{}, unavailable(obs.CauseConnectionBindingMismatch)
	}
	return connection, nil
}

func (service *Service) boundClaimedConnection(row oidcdb.GetOIDCAuthorizationAttemptForCompletionRow, authority persistedConnectionAuthority) (Connection, error) {
	connection := Connection{
		Issuer: row.Issuer, ClientID: row.ClientID, ClientSecretReference: row.ClientSecretReference,
		ClientSecretVersionLocator: authority.secretVersionLocator,
		RedirectURI:                row.RedirectUri, DiscoveryDocumentURI: row.DiscoveryDocumentUri,
		AuthorizationEndpoint: authority.authorizationEndpoint,
		TokenEndpoint:         row.TokenEndpoint, TokenEndpointAuthMethod: authority.authMethod,
		JWKSURI: row.JwksUri, JITEnabled: row.JitEnabled,
		ConfigRevision: authority.revision, ConfigDigest: authority.digest,
	}
	if len(row.DiscoveryDocumentDigest) != sha256.Size {
		return Connection{}, unavailable(obs.CauseConnectionAuthorityUnreadable)
	}
	copy(connection.DiscoveryDocumentDigest[:], row.DiscoveryDocumentDigest)
	if connection.Issuer != service.binding.Issuer || connection.ClientID != service.binding.ClientID || connection.RedirectURI != service.binding.RedirectURI ||
		!validPersistedConnectionConfig(connection) {
		return Connection{}, unavailable(obs.CauseConnectionBindingMismatch)
	}
	return connection, nil
}

func validBinding(binding ClientBinding) bool {
	return validIssuer(binding.Issuer) && validClientIdentifier(binding.ClientID) && exactHTTPSURL(binding.RedirectURI)
}

func validClientIdentifier(value string) bool {
	return value != "" && utf8.ValidString(value) && len(value) <= DefaultLimits().ClientIdentifierUTF8Bytes
}

func (service *Service) providerHTTPClient(connection Connection) (*http.Client, error) {
	if service == nil || service.httpClient == nil {
		return nil, unavailable(obs.CauseProviderClientUnconfigured)
	}
	client, err := NewProviderHTTPClient(service.httpClient.Transport, connection)
	if err != nil {
		return nil, unavailable(obs.CauseProviderClientUnavailable)
	}
	client.Timeout = service.httpClient.Timeout
	return client, nil
}

func validConnection(connection Connection) bool {
	return validPersistedConnectionConfig(connection)
}

func tokenEndpointOAuthAuthStyle(method TokenEndpointAuthMethod) (oauth2.AuthStyle, error) {
	if method != tokenEndpointAuthClientSecretBasic {
		return oauth2.AuthStyleAutoDetect, ErrConfiguration
	}
	return oauth2.AuthStyleInHeader, nil
}

type persistedConnectionAuthority struct {
	secretVersionLocator  string
	authorizationEndpoint string
	authMethod            TokenEndpointAuthMethod
	revision              int64
	digest                [sha256.Size]byte
}

type connectionConfigBinding struct {
	revision int64
	digest   [sha256.Size]byte
}

func loadPersistedConnectionAuthority(ctx context.Context, tx pgx.Tx, connectionID pgtype.UUID) (persistedConnectionAuthority, error) {
	if tx == nil || !connectionID.Valid {
		return persistedConnectionAuthority{}, unavailable(obs.CauseConnectionAuthorityUnreadable)
	}
	var secretVersionLocator, authorizationEndpoint, persistedMethod string
	var revision int64
	var digest []byte
	if err := tx.QueryRow(ctx, `
SELECT client_secret_version_locator, authorization_endpoint,
       token_endpoint_auth_method, config_revision, config_digest
FROM oidc_connections
WHERE id = $1 AND state = 'active'`, connectionID).Scan(
		&secretVersionLocator, &authorizationEndpoint, &persistedMethod, &revision, &digest,
	); err != nil {
		return persistedConnectionAuthority{}, unavailable(obs.CauseConnectionAuthorityUnreadable)
	}
	method, ok := parseTokenEndpointAuthMethod(persistedMethod)
	if !ok || secretVersionLocator == "" || revision < 1 || len(digest) != sha256.Size {
		return persistedConnectionAuthority{}, unavailable(obs.CauseConnectionAuthorityUnreadable)
	}
	result := persistedConnectionAuthority{
		secretVersionLocator: secretVersionLocator, authorizationEndpoint: authorizationEndpoint,
		authMethod: method, revision: revision,
	}
	copy(result.digest[:], digest)
	return result, nil
}

func loadInstanceIdentity(ctx context.Context, tx pgx.Tx) ([]byte, error) {
	var instanceID pgtype.UUID
	if err := tx.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instanceID); err != nil || !instanceID.Valid {
		return nil, unavailable(obs.CauseInstanceIdentityUnreadable)
	}
	parsed := uuid.UUID(instanceID.Bytes)
	return append([]byte(nil), parsed[:]...), nil
}
