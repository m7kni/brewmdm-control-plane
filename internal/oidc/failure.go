package oidc

import (
	"context"
	"errors"
	"net/http"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"golang.org/x/oauth2"
)

// authenticationFailure tags a refusal with the exact branch that produced it.
//
// It exists because every public OIDC failure is deliberately indistinguishable
// - one status, one body, no hint. That property is worth keeping and it made
// the surface undiagnosable, so the cause travels inside the error to the one
// place that logs it and is then dropped. The wrapper always unwraps to the
// same public sentinel the branch used to return, so every existing errors.Is
// check keeps its meaning, and the public boundary still returns the bare
// sentinel so nothing about the cause can reach the client.
//
// The cause is a closed identifier. Never put a wrapped provider message,
// request value, or credential in here.
type authenticationFailure struct {
	cause  obs.AuthenticationCause
	public error
	// providerStatusCode and providerErrorCode are populated only for a failed
	// token exchange, from the two bounded fields of an oauth2 retrieve error.
	providerStatusCode int
	providerErrorCode  obs.OAuthErrorCode
}

func (failure authenticationFailure) Error() string { return failure.public.Error() }

func (failure authenticationFailure) Unwrap() error { return failure.public }

// unavailable tags a branch that refuses with the public ErrUnavailable.
func unavailable(cause obs.AuthenticationCause) error {
	return authenticationFailure{cause: cause, public: ErrUnavailable}
}

// admissionExhausted tags the one start-ceremony branch whose public error is
// distinguishable, so the HTTP layer keeps returning 429 rather than 503.
func admissionExhausted() error {
	return authenticationFailure{cause: obs.CauseAdmissionExhausted, public: ErrAdmissionExhausted}
}

// tokenExchangeFailure records the bounded parts of a provider token-error
// response alongside the cause. ErrorDescription, ErrorURI and the raw body are
// deliberately discarded: they are arbitrary provider-controlled text.
func tokenExchangeFailure(err error) error {
	failure := authenticationFailure{cause: obs.CauseTokenExchangeFailed, public: ErrUnavailable}
	var retrieve *oauth2.RetrieveError
	if !errors.As(err, &retrieve) {
		return failure
	}
	if response := retrieve.Response; response != nil && response.StatusCode >= 100 && response.StatusCode <= 599 {
		failure.providerStatusCode = response.StatusCode
	}
	if code := obs.OAuthErrorCode(retrieve.ErrorCode); obs.ValidOAuthErrorCode(code) {
		failure.providerErrorCode = code
	}
	return failure
}

// reportAuthenticationFailure emits exactly one record naming the branch that
// refused. Untagged errors - a transaction that failed to begin or commit, say
// - report the supplied fallback, so an unexplained refusal is still visible
// and still tells you which ceremony it was.
func reportAuthenticationFailure(ctx context.Context, route obs.Route, err error, fallback obs.AuthenticationCause) {
	event := obs.AuthenticationFailure{
		Subsystem: obs.AuthenticationSubsystemOIDC,
		Route:     route,
		Cause:     fallback,
	}
	var failure authenticationFailure
	if errors.As(err, &failure) && obs.ValidAuthenticationCause(failure.cause) {
		event.Cause = failure.cause
		event.ProviderStatusCode = failure.providerStatusCode
		event.ProviderErrorCode = failure.providerErrorCode
	}
	obs.RecordAuthenticationFailure(ctx, event)
}

// reportHTTPAuthenticationFailure is the handler-side counterpart for a
// rejection decided before or around the domain ceremony.
func reportHTTPAuthenticationFailure(request *http.Request, route obs.Route, cause obs.AuthenticationCause) {
	if request == nil {
		return
	}
	obs.RecordAuthenticationFailure(request.Context(), obs.AuthenticationFailure{
		Subsystem: obs.AuthenticationSubsystemOIDC,
		Route:     route,
		Cause:     cause,
	})
}
