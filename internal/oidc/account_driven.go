package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/url"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"golang.org/x/oauth2"
)

// AccountDrivenCallbackPath is the device-origin redirect URI registered on
// the startup-bound OIDC application.
const AccountDrivenCallbackPath = "/mdm/v1/account-driven/employee/callback"

var (
	// ErrAccountDrivenUnknownUser classifies a verified subject with no linked identity.
	ErrAccountDrivenUnknownUser = errors.New("account-driven OIDC identity not found")
	// ErrAccountDrivenInactiveUser classifies an inactive identity or user.
	ErrAccountDrivenInactiveUser = errors.New("account-driven OIDC identity or user inactive")
	// ErrAccountDrivenAuthorityChanged classifies a stale binding or a reserved subject.
	ErrAccountDrivenAuthorityChanged = errors.New("account-driven OIDC authority refused")
)

// AccountDrivenProvider runs identity-only sign-in on the configured device
// host. Its successful callback settles an enrolment grant without provisioning
// a user or minting a console or portal session.
type AccountDrivenProvider struct {
	Authentication HTTPAuthenticationFactory
	Host           string
}

func (p AccountDrivenProvider) factory() *StartupBoundAuthenticationFactory {
	factory, _ := p.Authentication.(*StartupBoundAuthenticationFactory)
	return factory
}

func (p AccountDrivenProvider) redirectURI() (string, bool) {
	redirect := url.URL{Scheme: "https", Host: p.Host, Path: AccountDrivenCallbackPath}
	raw := redirect.String()
	return raw, redirect.Hostname() != "" && exactHTTPSURL(raw)
}

func (p AccountDrivenProvider) active(ctx context.Context) (*Service, error) {
	factory := p.factory()
	if _, valid := p.redirectURI(); !valid || factory == nil {
		return nil, ErrUnavailable
	}
	a, err := factory.Active(ctx)
	s, ok := a.(*Service)
	if err != nil || !ok || s == nil || s.startupBinding == nil {
		return nil, ErrUnavailable
	}
	return s, nil
}

// Ready checks the startup binding without contacting the identity provider.
func (p AccountDrivenProvider) Ready(ctx context.Context) bool {
	_, err := p.active(ctx)
	return err == nil
}

func accountDrivenAttempt(redirectURI string, attempt uuid.UUID) attemptKind {
	domain := "brewmdm.oidc-account-driven/v1\x00" + attempt.String() + "\x00" + redirectURI
	return attemptKind{
		stateDigest:       func(value string) [sha256.Size]byte { return enrolmentDigest(domain+"\x00state", value) },
		correlationDigest: func(value string) [sha256.Size]byte { return enrolmentDigest(domain+"\x00browser", value) },
		parameters:        []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("response_mode", "query")},
		redirectURI:       redirectURI,
	}
}

// Begin starts a dedicated browser exchange. The hint only pre-fills the
// identity provider's sign-in form and is never used to resolve the identity.
func (p AccountDrivenProvider) Begin(ctx context.Context, attempt uuid.UUID, hint string) (AuthorizationRequest, error) {
	if attempt == uuid.Nil {
		return AuthorizationRequest{}, ErrUnavailable
	}
	s, err := p.active(ctx)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	redirect, _ := p.redirectURI()
	kind := accountDrivenAttempt(redirect, attempt)
	if hint != "" {
		kind.parameters = append(kind.parameters, oauth2.SetAuthURLParam("login_hint", hint))
	}
	return s.beginAttempt(ctx, kind)
}

// Cancel consumes a correlated attempt without exchanging provider credentials.
func (p AccountDrivenProvider) Cancel(ctx context.Context, attempt uuid.UUID, state, correlation string) error {
	if attempt == uuid.Nil {
		return ErrUnavailable
	}
	limits := DefaultLimits()
	if _, err := parsePresentedSecret(state, limits.StateBytes); err != nil {
		return ErrUnavailable
	}
	if _, err := parsePresentedSecret(correlation, limits.StateBytes); err != nil {
		return ErrUnavailable
	}
	s, err := p.active(ctx)
	if err != nil {
		return err
	}
	redirect, _ := p.redirectURI()
	kind := accountDrivenAttempt(redirect, attempt)
	_, err = s.claimAuthorization(ctx, uuid.Nil, kind.stateDigest(state), kind.correlationDigest(correlation))
	return err
}

// Complete verifies and consumes the attempt, then settles a grant under the
// directory authority locks. settle must write only through tx. The caller
// publishes an enrolment result after Complete returns successfully.
func (p AccountDrivenProvider) Complete(ctx context.Context, attempt uuid.UUID, state, code, correlation string, settle func(pgx.Tx, EnrolmentIdentity) error) error {
	if attempt == uuid.Nil || settle == nil {
		return ErrUnavailable
	}
	s, err := p.active(ctx)
	if err != nil {
		return err
	}
	redirect, _ := p.redirectURI()
	claimed, verified, err := s.exchangeAttempt(ctx, accountDrivenAttempt(redirect, attempt), state, code, correlation)
	if err != nil {
		return err
	}
	var callbackErr error
	err = storepkg.WithTx(ctx, s.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		// SCIM's lifecycle writers take this before locking directory rows.
		// Hold it before taking any binding, identity or enrolment row lock.
		if err := auth.AcquireOwnerInvariantLock(ctx, tx); err != nil {
			return ErrUnavailable
		}
		persisted, selector, err := lockAccountDrivenBinding(ctx, tx, s.startupBinding)
		if err != nil {
			return err
		}
		if persisted.id != claimed.connectionID || !sameConnectionConfig(persisted.connection, claimed.connection) ||
			persisted.connection.Issuer != verified.identity.Issuer || verified.identity.Subject == selector.subject {
			return ErrAccountDrivenAuthorityChanged
		}
		var identity EnrolmentIdentity
		var active bool
		err = tx.QueryRow(ctx, `SELECT id, user_id, state = 'active' FROM oidc_identities
WHERE connection_id = $1 AND issuer = $2 AND subject = $3 FOR SHARE`,
			persisted.id, verified.identity.Issuer, verified.identity.Subject).Scan(&identity.IdentityID, &identity.UserID, &active)
		if err := accountDrivenIdentityStatus(err, active); err != nil {
			return err
		}
		if err := lockAccountDrivenUser(ctx, tx, identity.UserID); err != nil {
			return err
		}
		identity.AuthorityDigest = enrolmentAuthorityDigest(s.startupBinding, persisted.connection, identity.UserID, identity.IdentityID, verified.identity.Subject)
		if callbackErr = settle(tx, identity); callbackErr != nil {
			return callbackErr
		}
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil || !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
			return ErrUnavailable
		}
		return nil
	})
	switch {
	case callbackErr != nil:
		return callbackErr
	case err == nil, errors.Is(err, ErrAccountDrivenUnknownUser), errors.Is(err, ErrAccountDrivenInactiveUser), errors.Is(err, ErrAccountDrivenAuthorityChanged):
		return err
	default:
		return ErrUnavailable
	}
}

func lockAccountDrivenBinding(ctx context.Context, tx pgx.Tx, binding *StartupBinding) (*persistedBinding, *persistedSelector, error) {
	persisted, err := readActiveBinding(ctx, tx, true)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if persisted == nil || persisted.id != binding.connectionID ||
		subtle.ConstantTimeCompare(persisted.trustDigest, binding.trustDigest[:]) != 1 {
		return nil, nil, ErrAccountDrivenAuthorityChanged
	}
	// Selector writers hold the connection lock before they change it.
	selector, err := readEmergencySelector(ctx, tx, false)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	if !binding.trust.boundTo(persisted, selector) {
		return nil, nil, ErrAccountDrivenAuthorityChanged
	}
	return persisted, selector, nil
}

func accountDrivenIdentityStatus(err error, active bool) error {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return ErrAccountDrivenUnknownUser
	case err != nil:
		return ErrUnavailable
	case !active:
		return ErrAccountDrivenInactiveUser
	default:
		return nil
	}
}

func lockAccountDrivenUser(ctx context.Context, tx pgx.Tx, userID uuid.UUID) error {
	var active bool
	err := tx.QueryRow(ctx, `SELECT state = 'active' FROM users WHERE id = $1 FOR SHARE`, userID).Scan(&active)
	return accountDrivenIdentityStatus(err, active)
}

// Recheck locks the active startup binding and the identity and user that
// authenticated. Callers hold the Owner invariant lock and still check the
// ceremony's SCIM authority in the same transaction. No provider call occurs.
func (p AccountDrivenProvider) Recheck(ctx context.Context, tx pgx.Tx, identityID, userID uuid.UUID) error {
	factory := p.factory()
	if factory == nil || factory.binding == nil || tx == nil || identityID == uuid.Nil || userID == uuid.Nil {
		return ErrUnavailable
	}
	persisted, selector, err := lockAccountDrivenBinding(ctx, tx, factory.binding)
	if err != nil {
		return err
	}
	var subject string
	var active bool
	err = tx.QueryRow(ctx, `SELECT subject, state = 'active' FROM oidc_identities
WHERE id = $1 AND user_id = $2 AND connection_id = $3 AND issuer = $4 FOR SHARE`,
		identityID, userID, persisted.id, persisted.connection.Issuer).Scan(&subject, &active)
	if err := accountDrivenIdentityStatus(err, active); err != nil {
		return err
	}
	if subject == selector.subject {
		return ErrAccountDrivenAuthorityChanged
	}
	return lockAccountDrivenUser(ctx, tx, userID)
}
