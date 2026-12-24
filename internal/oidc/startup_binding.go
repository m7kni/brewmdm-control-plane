package oidc

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Startup-bound OIDC (#1666, #1656). The deployment supplies one
// issuer and client, the registered redirect, the five custody inputs and the
// emergency Owner selector at process start. The service validates all of it
// before publishing any route and binds the persisted active connection to
// exactly those inputs by a trust digest. A restart with unchanged inputs
// needs no provider request, so an identity provider outage cannot stop a
// local API from starting; any changed input is refused until the deployment
// preflight/apply procedure switches the binding while the server is stopped.

var (
	// ErrStartupBindingInvalid is a syntactically or semantically invalid
	// startup trust input.
	ErrStartupBindingInvalid = errors.New("oidc startup binding input is invalid")
	// ErrStartupBindingMismatch refuses a restart whose inputs differ from the
	// persisted binding. Change them with preflight and apply.
	ErrStartupBindingMismatch = errors.New("oidc startup binding does not match the persisted binding")
	// ErrStartupBindingRequiresApply refuses the empty-install shortcut on a
	// database that already holds users or connections.
	ErrStartupBindingRequiresApply = errors.New("oidc startup binding requires a deployment apply on a populated database")
	// ErrStartupBindingUnavailable is a database or provider failure.
	ErrStartupBindingUnavailable = errors.New("oidc startup binding is unavailable")
)

// StartupTrust is the validated process trust root. Its custody material is
// held only as owned copies behind the static resolvers.
type StartupTrust struct {
	Binding             ClientBinding
	ClientSecret        ClientSecretBinding
	AttemptKeyReference string
	EmergencySubject    string
	EmergencyClaim      string
	emergencyClaimValue *string // nil is Boolean-only, not an empty claim value.
	firstOwnerEmail     func() string
	secretResolver      ClientSecretResolver
	attemptKeys         AttemptKeyCustody
	secretVerifier      [sha256.Size]byte
	attemptKeyVerifier  [sha256.Size]byte
}

// NewStartupTrust re-validates the configuration loader's output against the
// protocol-owned OIDC bounds and derives the keyed custody verifiers.
func NewStartupTrust(process config.OIDCStartupTrust) (StartupTrust, error) {
	secret := process.ClientSecretMaterial()
	defer clear(secret)
	attemptKey := process.AttemptKey()
	defer clear(attemptKey)
	trust := StartupTrust{
		Binding:             ClientBinding{Issuer: process.Issuer, ClientID: process.ClientID, RedirectURI: process.RedirectURI},
		ClientSecret:        ClientSecretBinding{Reference: process.ClientSecretReference, VersionLocator: process.ClientSecretVersionLocator},
		AttemptKeyReference: process.AttemptKeyReference,
		EmergencySubject:    process.BreakGlassSubject,
		EmergencyClaim:      process.BreakGlassClaim,
		firstOwnerEmail:     process.InitialOwnerEmail,
	}
	if value, present := process.BreakGlassClaimValue(); present {
		trust.emergencyClaimValue = &value
	}
	switch {
	case !validClientSecretReference(trust.ClientSecret.Reference):
		return StartupTrust{}, config.InvalidOIDCCustody("BREWMDM_OIDC_CLIENT_SECRET_REFERENCE", ErrStartupBindingInvalid)
	case !validVersionLocator(trust.ClientSecret.VersionLocator):
		return StartupTrust{}, config.InvalidOIDCCustody("BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR", ErrStartupBindingInvalid)
	case !validAttemptKeyReference(trust.AttemptKeyReference):
		return StartupTrust{}, config.InvalidOIDCCustody("BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE", ErrStartupBindingInvalid)
	}
	if !validBinding(trust.Binding) || !validEmergencySelector(trust.EmergencySubject, trust.EmergencyClaim, trust.emergencyClaimValue) || len(secret) == 0 {
		return StartupTrust{}, ErrStartupBindingInvalid
	}
	var err error
	if trust.secretResolver, err = NewStaticClientSecretResolver(trust.ClientSecret, secret); err != nil {
		return StartupTrust{}, ErrStartupBindingInvalid
	}
	if trust.attemptKeys, err = NewStaticAttemptKeyCustody(trust.AttemptKeyReference, attemptKey); err != nil {
		return StartupTrust{}, ErrStartupBindingInvalid
	}
	trust.secretVerifier = custodyVerifier(secret, "client-secret", trust.ClientSecret.Reference, trust.ClientSecret.VersionLocator)
	trust.attemptKeyVerifier = custodyVerifier(attemptKey, "attempt-key", trust.AttemptKeyReference)
	return trust, nil
}

func (trust StartupTrust) valid() bool {
	return validBinding(trust.Binding) && validClientSecretBinding(trust.ClientSecret) && validAttemptKeyReference(trust.AttemptKeyReference) &&
		validEmergencySelector(trust.EmergencySubject, trust.EmergencyClaim, trust.emergencyClaimValue) && trust.secretResolver != nil && trust.attemptKeys != nil &&
		trust.secretVerifier != ([sha256.Size]byte{}) && trust.attemptKeyVerifier != ([sha256.Size]byte{})
}

func (trust StartupTrust) initialOwnerEmail() string {
	if trust.firstOwnerEmail == nil {
		return ""
	}
	return trust.firstOwnerEmail()
}

func validEmergencySelector(subject, claim string, value *string) bool {
	if subject == "" {
		return claim == "" && value == nil
	}
	return validClientIdentifier(subject) && config.ValidBreakGlassClaimName(claim) &&
		(value == nil || config.ValidBreakGlassClaimValue(*value))
}

// custodyVerifier is the keyed verification value that detects changed
// custody material under unchanged references. It is an HMAC keyed by the
// material itself over its domain-separated coordinates, so neither the
// material nor a reusable digest of it enters PostgreSQL.
func custodyVerifier(material []byte, purpose string, coordinates ...string) [sha256.Size]byte {
	mac := hmac.New(sha256.New, material)
	writeFrames(mac, append([]string{"brewmdm.oidc-custody-verifier/v1", purpose}, coordinates...)...)
	var result [sha256.Size]byte
	copy(result[:], mac.Sum(nil))
	return result
}

func writeFrames(writer io.Writer, frames ...string) {
	var length [4]byte
	for _, frame := range frames {
		binary.BigEndian.PutUint32(length[:], uint32(min(len(frame), math.MaxUint32))) // #nosec G115 -- bounded above.
		_, _ = writer.Write(length[:])
		_, _ = writer.Write([]byte(frame))
	}
}

// startupTrustDigest authenticates every startup trust input together with
// the discovery metadata the binding was validated against. Admission policy
// (JIT) and timestamps are deliberately outside it.
func startupTrustDigest(trust StartupTrust, metadata Connection) ([sha256.Size]byte, error) {
	method, ok := metadata.TokenEndpointAuthMethod.databaseValue()
	if !trust.valid() || !ok || !exactHTTPSURL(metadata.AuthorizationEndpoint) || !exactHTTPSURL(metadata.TokenEndpoint) ||
		!exactHTTPSURL(metadata.JWKSURI) || !exactHTTPSURL(metadata.DiscoveryDocumentURI) || metadata.DiscoveryDocumentDigest == ([sha256.Size]byte{}) {
		return [sha256.Size]byte{}, ErrStartupBindingInvalid
	}
	digest := sha256.New()
	writeFrames(digest,
		"brewmdm.oidc-startup-trust/v1",
		trust.Binding.Issuer, trust.Binding.ClientID, trust.Binding.RedirectURI,
		metadata.DiscoveryDocumentURI, string(metadata.DiscoveryDocumentDigest[:]),
		metadata.AuthorizationEndpoint, metadata.TokenEndpoint, metadata.JWKSURI, method,
		trust.ClientSecret.Reference, trust.ClientSecret.VersionLocator, string(trust.secretVerifier[:]),
		trust.AttemptKeyReference, string(trust.attemptKeyVerifier[:]),
		trust.EmergencySubject, trust.EmergencyClaim,
	)
	if trust.emergencyClaimValue != nil {
		// Append a presence frame and a value frame only when set. With no
		// value the deployed Boolean-only digest is byte-for-byte unchanged.
		writeFrames(digest, "emergency-claim-value", *trust.emergencyClaimValue)
	}
	var result [sha256.Size]byte
	copy(result[:], digest.Sum(nil))
	return result, nil
}

// StartupBinding is the validated result of InitializeStartupBinding: the
// trust inputs and the exact persisted binding they were matched to.
type StartupBinding struct {
	trust        StartupTrust
	connectionID uuid.UUID
	trustDigest  [sha256.Size]byte
}

func (binding *StartupBinding) ConnectionID() uuid.UUID { return binding.connectionID }

// persistedBinding is the active connection with its trust digest.
type persistedBinding struct {
	id          uuid.UUID
	connection  Connection
	trustDigest []byte
}

func readActiveBinding(ctx context.Context, tx pgx.Tx, lock bool) (*persistedBinding, error) {
	query := `
SELECT id, issuer, client_id, client_secret_reference, client_secret_version_locator,
       redirect_uri, discovery_document_uri, discovery_document_digest,
       authorization_endpoint, token_endpoint, token_endpoint_auth_method, jwks_uri,
       jit_enabled, config_revision, config_digest, trust_digest
FROM oidc_connections
WHERE state = 'active'`
	if lock {
		query += " FOR UPDATE"
	}
	var result persistedBinding
	var method string
	var discoveryDigest, configDigest []byte
	err := tx.QueryRow(ctx, query).Scan(&result.id, &result.connection.Issuer, &result.connection.ClientID,
		&result.connection.ClientSecretReference, &result.connection.ClientSecretVersionLocator,
		&result.connection.RedirectURI, &result.connection.DiscoveryDocumentURI, &discoveryDigest,
		&result.connection.AuthorizationEndpoint, &result.connection.TokenEndpoint, &method, &result.connection.JWKSURI,
		&result.connection.JITEnabled, &result.connection.ConfigRevision, &configDigest, &result.trustDigest)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || len(discoveryDigest) != sha256.Size || len(configDigest) != sha256.Size {
		return nil, ErrStartupBindingUnavailable
	}
	parsed, ok := parseTokenEndpointAuthMethod(method)
	if !ok {
		return nil, ErrStartupBindingUnavailable
	}
	result.connection.TokenEndpointAuthMethod = parsed
	copy(result.connection.DiscoveryDocumentDigest[:], discoveryDigest)
	copy(result.connection.ConfigDigest[:], configDigest)
	if !validPersistedConnectionConfig(result.connection) {
		return nil, ErrStartupBindingUnavailable
	}
	return &result, nil
}

type persistedSelector struct {
	connectionID        uuid.UUID
	subject, claim      string
	claimValue          *string
	generation          int64
	protectedUserID     *uuid.UUID
	protectedIdentityID *uuid.UUID
}

func readEmergencySelector(ctx context.Context, tx pgx.Tx, lock bool) (*persistedSelector, error) {
	query := `SELECT connection_id, subject, claim_name, claim_value, generation, protected_user_id, protected_identity_id FROM oidc_emergency_selectors WHERE singleton`
	if lock {
		query += " FOR UPDATE"
	}
	return scanEmergencySelector(tx.QueryRow(ctx, query))
}

func scanEmergencySelector(row pgx.Row) (*persistedSelector, error) {
	var selector persistedSelector
	err := row.Scan(&selector.connectionID, &selector.subject, &selector.claim, &selector.claimValue, &selector.generation, &selector.protectedUserID, &selector.protectedIdentityID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, ErrStartupBindingUnavailable
	}
	return &selector, nil
}

// boundTo reports whether the persisted binding is exactly this trust input.
func (trust StartupTrust) boundTo(binding *persistedBinding, selector *persistedSelector) bool {
	if binding == nil || selector == nil || len(binding.trustDigest) != sha256.Size {
		return false
	}
	expected, err := startupTrustDigest(trust, binding.connection)
	return err == nil && subtle.ConstantTimeCompare(expected[:], binding.trustDigest) == 1 &&
		binding.connection.Issuer == trust.Binding.Issuer && binding.connection.ClientID == trust.Binding.ClientID &&
		binding.connection.RedirectURI == trust.Binding.RedirectURI &&
		binding.connection.ClientSecretReference == trust.ClientSecret.Reference &&
		binding.connection.ClientSecretVersionLocator == trust.ClientSecret.VersionLocator &&
		trust.matchesEmergencySelector(binding.id, selector)
}

func (trust StartupTrust) matchesEmergencySelector(connectionID uuid.UUID, selector *persistedSelector) bool {
	return selector != nil && selector.connectionID == connectionID && selector.subject == trust.EmergencySubject && selector.claimMatches(trust)
}

func (selector *persistedSelector) claimMatches(trust StartupTrust) bool {
	return selector.claim == trust.EmergencyClaim && sameOptionalClaimValue(selector.claimValue, trust.emergencyClaimValue)
}

func sameOptionalClaimValue(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

// InitializeStartupBinding runs before any route is published. With an
// active binding it compares the inputs to the persisted digest and makes no
// provider request. On an empty database it validates discovery and creates
// the binding and the emergency selector directly; a populated database
// without a startup binding must use the deployment apply instead.
func InitializeStartupBinding(ctx context.Context, pool *pgxpool.Pool, trust StartupTrust, discoveryClient *http.Client, auditor audit.Appender) (*StartupBinding, error) {
	if pool == nil || !trust.valid() || auditor == nil {
		return nil, ErrStartupBindingInvalid
	}
	var existing *persistedBinding
	var selector *persistedSelector
	var empty bool
	err := storepkg.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		if existing, err = readActiveBinding(ctx, tx, false); err != nil {
			return err
		}
		if selector, err = readEmergencySelector(ctx, tx, false); err != nil {
			return err
		}
		empty, err = databaseIsEmpty(ctx, tx)
		return err
	})
	if err != nil {
		return nil, bindingError(err)
	}
	if existing != nil {
		if !trust.boundTo(existing, selector) {
			return nil, ErrStartupBindingMismatch
		}
		return &StartupBinding{trust: trust, connectionID: existing.id, trustDigest: [sha256.Size]byte(existing.trustDigest)}, nil
	}
	if !empty {
		return nil, ErrStartupBindingRequiresApply
	}
	if trust.EmergencySubject == "" && trust.initialOwnerEmail() == "" {
		return nil, ErrStartupBindingInvalid
	}
	if discoveryClient == nil {
		return nil, ErrStartupBindingUnavailable
	}
	if err := attestStartupCustody(ctx, trust); err != nil {
		return nil, err
	}
	metadata, err := NewDiscoveryAcquirer(discoveryClient).Acquire(ctx, trust.Binding, trust.ClientSecret, false)
	if err != nil {
		return nil, ErrStartupBindingUnavailable
	}
	digest, err := startupTrustDigest(trust, metadata)
	if err != nil {
		return nil, err
	}
	var created uuid.UUID
	err = storepkg.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrStartupBindingUnavailable
		}
		stillEmpty, err := databaseIsEmpty(ctx, tx)
		if err != nil {
			return err
		}
		if !stillEmpty {
			return ErrStartupBindingRequiresApply
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrStartupBindingUnavailable
		}
		created, err = insertBoundConnection(ctx, tx, metadata, digest, now)
		if err != nil {
			return err
		}
		if err := insertEmergencySelector(ctx, tx, created, trust, now); err != nil {
			return err
		}
		available, err := bindFirstOwnerInstall(ctx, tx, created)
		if err != nil {
			return err
		}
		if trust.EmergencySubject == "" && !available {
			return ErrStartupBindingInvalid
		}
		entry, err := audit.NewOIDCBindingReplaced(created.String(), 1, 1, audit.OIDCBindingInitialised)
		if err != nil {
			return ErrStartupBindingUnavailable
		}
		if err := auditor.Append(ctx, tx, entry); err != nil {
			return ErrStartupBindingUnavailable
		}
		return nil
	})
	if err != nil {
		return nil, bindingError(err)
	}
	return &StartupBinding{trust: trust, connectionID: created, trustDigest: digest}, nil
}

func insertEmergencySelector(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, trust StartupTrust, now time.Time) error {
	// Like selector replacement, keep the value out of SQL text even with a
	// pool default that would otherwise interpolate query arguments.
	if _, err := tx.Exec(ctx, `INSERT INTO oidc_emergency_selectors (connection_id, subject, claim_name, claim_value, generation, updated_at) VALUES ($1, $2, $3, $4, 1, $5)`,
		pgx.QueryExecModeExec, connectionID, trust.EmergencySubject, trust.EmergencyClaim, trust.emergencyClaimValue, now); err != nil {
		return ErrStartupBindingUnavailable
	}
	return nil
}

// databaseIsEmpty is the only condition for the first-start shortcut: no
// user, connection (active or retired) or identity has ever existed.
func databaseIsEmpty(ctx context.Context, tx pgx.Tx) (bool, error) {
	var populated bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users) OR EXISTS (SELECT 1 FROM oidc_connections) OR EXISTS (SELECT 1 FROM oidc_identities)`).Scan(&populated); err != nil {
		return false, ErrStartupBindingUnavailable
	}
	return !populated, nil
}

func attestStartupCustody(ctx context.Context, trust StartupTrust) error {
	material, err := resolveClientSecret(ctx, trust.secretResolver, trust.ClientSecret)
	clear(material)
	if err != nil {
		return ErrStartupBindingInvalid
	}
	key, err := resolveAttemptKey(ctx, trust.attemptKeys, trust.AttemptKeyReference)
	clear(key)
	if err != nil {
		return ErrStartupBindingInvalid
	}
	return nil
}

// insertBoundConnection creates a new active namespace at revision one with
// JIT off. Callers retire any previous active row first.
func insertBoundConnection(ctx context.Context, tx pgx.Tx, metadata Connection, trustDigest [sha256.Size]byte, now time.Time) (uuid.UUID, error) {
	metadata.JITEnabled = false
	next, err := connectionAtRevision(metadata, 1)
	if err != nil {
		return uuid.Nil, ErrStartupBindingInvalid
	}
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `
INSERT INTO oidc_connections (
    issuer, client_id, client_secret_reference, client_secret_version_locator,
    token_endpoint_auth_method, redirect_uri, discovery_document_uri, discovery_document_digest,
    authorization_endpoint, token_endpoint, jwks_uri, jit_enabled, config_revision, config_digest,
    trust_digest, created_at, updated_at
) VALUES ($1, $2, $3, $4, 'client_secret_basic', $5, $6, $7, $8, $9, $10, false, $11, $12, $13, $14, $14)
RETURNING id`, next.Issuer, next.ClientID, next.ClientSecretReference, next.ClientSecretVersionLocator,
		next.RedirectURI, next.DiscoveryDocumentURI, next.DiscoveryDocumentDigest[:], next.AuthorizationEndpoint,
		next.TokenEndpoint, next.JWKSURI, next.ConfigRevision, next.ConfigDigest[:], trustDigest[:], now).Scan(&id); err != nil || id == uuid.Nil {
		return uuid.Nil, ErrStartupBindingUnavailable
	}
	return id, nil
}

// StartupBoundAuthenticationFactory is the server's sign-in composition:
// its services take issuer, client, redirect and custody from the startup
// trust, carry the emergency selector, and refuse to act once the persisted
// binding no longer matches the binding the process started with.
type StartupBoundAuthenticationFactory struct {
	binding    *StartupBinding
	pool       *pgxpool.Pool
	random     io.Reader
	httpClient *http.Client
	sessions   GeneralSessionMinter
	auditor    audit.Appender
	admission  AuthorizationStartAdmission
	contacts   *brewcrypto.TxCipherFactory
}

// WithContactCipher gives the composition's services the optional
// transaction-bound email cipher that seals verified report contacts at
// sign-in, and the sign-in then asks the provider for the email scope. Without
// it no contact is projected. Production does not set it.
func (factory *StartupBoundAuthenticationFactory) WithContactCipher(cipher *brewcrypto.TxCipherFactory) *StartupBoundAuthenticationFactory {
	factory.contacts = cipher
	return factory
}

func NewStartupBoundAuthenticationFactory(binding *StartupBinding, pool *pgxpool.Pool, randomSource io.Reader, httpClient *http.Client, sessions GeneralSessionMinter, auditor audit.Appender, admission AuthorizationStartAdmission) (*StartupBoundAuthenticationFactory, error) {
	if binding == nil || binding.connectionID == uuid.Nil || !binding.trust.valid() || pool == nil || randomSource == nil || httpClient == nil || sessions == nil || auditor == nil || admission == nil {
		return nil, ErrStartupBindingInvalid
	}
	return &StartupBoundAuthenticationFactory{binding: binding, pool: pool, random: &synchronizedReader{reader: randomSource}, httpClient: httpClient, sessions: sessions, auditor: auditor, admission: admission}, nil
}

// SignInConfigured reports whether the persisted binding is still the one
// this process started with. It makes no provider request.
func (factory *StartupBoundAuthenticationFactory) SignInConfigured(ctx context.Context) (bool, error) {
	if factory == nil {
		return false, ErrUnavailable
	}
	current, err := factory.current(ctx)
	if err != nil {
		return false, ErrUnavailable
	}
	return current, nil
}

func (factory *StartupBoundAuthenticationFactory) Active(ctx context.Context) (HTTPAuthentication, error) {
	if factory == nil {
		return nil, ErrUnavailable
	}
	current, err := factory.current(ctx)
	if err != nil || !current {
		return nil, ErrUnavailable
	}
	trust := factory.binding.trust
	return NewService(ServiceConfig{
		Pool: factory.pool, Binding: trust.Binding,
		AttemptKeyReference: trust.AttemptKeyReference, AttemptKeyCustody: trust.attemptKeys, Random: factory.random,
		HTTPClient: factory.httpClient, SecretResolver: trust.secretResolver, SessionMinter: factory.sessions,
		Auditor: factory.auditor, Admission: factory.admission,
		StartupBinding: factory.binding, ContactCipher: factory.contacts,
	}), nil
}

func (factory *StartupBoundAuthenticationFactory) current(ctx context.Context) (bool, error) {
	var current bool
	err := storepkg.WithTx(ctx, factory.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		current, err = startupBindingCurrent(ctx, tx, factory.binding, false)
		return err
	})
	return current, err
}

// startupBindingCurrent compares the active row with the binding the process
// started with. With lock set it is the in-transaction stale-binding check
// that follows the connection row lock.
func startupBindingCurrent(ctx context.Context, tx pgx.Tx, binding *StartupBinding, lock bool) (bool, error) {
	if binding == nil {
		return false, ErrUnavailable
	}
	query := `SELECT trust_digest FROM oidc_connections WHERE id = $1 AND state = 'active'`
	if lock {
		query += " FOR UPDATE"
	}
	var digest []byte
	err := tx.QueryRow(ctx, query, binding.connectionID).Scan(&digest)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	return len(digest) == sha256.Size && subtle.ConstantTimeCompare(digest, binding.trustDigest[:]) == 1, nil
}
