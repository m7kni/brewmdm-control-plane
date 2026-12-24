package oidc

import (
	"context"
	"net/http"
	"net/url"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// ADECallbackPath must be registered on the startup-bound OIDC application.
const ADECallbackPath = "/mdm/v1/ade/auth/callback"

// ADEProvider uses a dedicated redirect URI and per-attempt correlation domains.
type ADEProvider struct {
	Authentication HTTPAuthenticationFactory
	Host           string
}

func (p ADEProvider) active(ctx context.Context, id uuid.UUID) (*Service, attemptKind, error) {
	if p.Authentication == nil || p.Host == "" || id == uuid.Nil {
		return nil, attemptKind{}, ErrUnavailable
	}
	a, err := p.Authentication.Active(ctx)
	s, ok := a.(*Service)
	if err != nil || !ok || s == nil || s.startupBinding == nil {
		return nil, attemptKind{}, ErrUnavailable
	}
	redirect := url.URL{Scheme: "https", Host: p.Host, Path: ADECallbackPath}
	return s, platformSSOAttempt(redirect.String(), id), nil
}

// Begin requests the same enrolment admission as Platform SSO without requiring an extension.
func (p ADEProvider) Begin(ctx context.Context, id uuid.UUID) (AuthorizationRequest, error) {
	s, k, err := p.active(ctx, id)
	if err != nil {
		return AuthorizationRequest{}, err
	}
	if s.contactCipher != nil {
		k.scopes = []string{"profile", "email"}
	}
	return s.beginAttempt(ctx, k)
}

// Complete records the identity in the admission transaction without opening a session.
func (p ADEProvider) Complete(r *http.Request, id uuid.UUID, browser string, settle func(pgx.Tx, EnrolmentIdentity) error) error {
	if r.Method != http.MethodGet || !emptyRequestBody(r) || len(r.RequestURI) > DefaultLimits().AuthorizationCallbackIngressBytes {
		return ErrUnavailable
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	state, ok := exactQueryValue(q, "state")
	code, valid := exactQueryValue(q, "code")
	if err != nil || !ok || !valid || !onlyExpectedCallbackQuery(q) {
		return ErrUnavailable
	}
	s, k, err := p.active(r.Context(), id)
	if err != nil {
		return err
	}
	return s.completeDeviceSignIn(r.Context(), k, state, code, browser, settle)
}

// MatchesLegacyCallback checks the fixed cookie set by a server before
// per-state cookies. A different callback must never settle that attempt.
func (p ADEProvider) MatchesLegacyCallback(ctx context.Context, id uuid.UUID, state, browser string) bool {
	s, k, err := p.active(ctx, id)
	if err != nil {
		return false
	}
	key, binding := k.stateDigest(state), k.correlationDigest(browser)
	var matches bool
	return s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM oidc_authorization_attempts WHERE state_digest=$1 AND browser_correlation_digest=$2 AND consumed_at IS NULL)`, key[:], binding[:]).Scan(&matches) == nil && matches
}
