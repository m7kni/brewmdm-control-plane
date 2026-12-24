package oidc

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
)

// PlatformSSOCallbackPath is the device-origin redirect registered on the
// Entra application. It can never mint a console or enrolment portal session.
const PlatformSSOCallbackPath = string(obs.RouteADEPlatformSSOCallback)

const platformSSOOIDCCookie = "__Host-brewmdm-psso-oidc"

// PlatformSSOProvider uses the existing startup-bound Entra client, not a
// second client secret or discovery trust. The application must also register
// this device-origin redirect URI.
type PlatformSSOProvider struct {
	authentication HTTPAuthenticationFactory
	tenant         uuid.UUID
	redirectURI    string
}

// NewPlatformSSOProvider composes the Entra browser flow without provider I/O.
func NewPlatformSSOProvider(authentication HTTPAuthenticationFactory, tenant uuid.UUID, deviceHost string) *PlatformSSOProvider {
	redirect := url.URL{Scheme: "https", Host: deviceHost, Path: PlatformSSOCallbackPath}
	return &PlatformSSOProvider{authentication: authentication, tenant: tenant, redirectURI: redirect.String()}
}

func (provider *PlatformSSOProvider) active(ctx context.Context) (platformSSOAuthentication, error) {
	if provider.authentication == nil || provider.tenant == uuid.Nil {
		return nil, ErrUnavailable
	}
	active, err := provider.authentication.Active(ctx)
	service, ok := active.(platformSSOAuthentication)
	if err != nil || !ok || !service.platformSSOIssuerMatches(provider.tenant) {
		return nil, ErrUnavailable
	}
	return service, nil
}

// Ready checks the configured provider without an outbound request.
func (provider *PlatformSSOProvider) Ready(ctx context.Context) bool {
	_, err := provider.active(ctx)
	return err == nil
}

type platformSSOAuthentication interface {
	platformSSOIssuerMatches(uuid.UUID) bool
	beginPlatformSSO(context.Context, string, uuid.UUID) (AuthorizationRequest, error)
	completePlatformSSO(context.Context, string, uuid.UUID, string, string, string, func(pgx.Tx) error) error
}

func (service *Service) platformSSOIssuerMatches(tenant uuid.UUID) bool {
	return service != nil && service.startupBinding != nil && tenant != uuid.Nil &&
		service.binding.Issuer == "https://login.microsoftonline.com/"+tenant.String()+"/v2.0"
}

func platformSSOAttempt(redirectURI string, attempt uuid.UUID) attemptKind {
	// A callback cannot swap ADE attempts, borrow a portal/console state, or
	// reuse a code with a different redirect URI, even in the same browser.
	domain := "brewmdm.oidc-platform-sso/v1\x00" + attempt.String() + "\x00" + redirectURI
	return attemptKind{
		stateDigest:       func(value string) [sha256.Size]byte { return enrolmentDigest(domain+"\x00state", value) },
		correlationDigest: func(value string) [sha256.Size]byte { return enrolmentDigest(domain+"\x00browser", value) },
		parameters:        []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("response_mode", "query")},
		redirectURI:       redirectURI,
	}
}

func (service *Service) beginPlatformSSO(ctx context.Context, redirectURI string, attempt uuid.UUID) (AuthorizationRequest, error) {
	result, err := service.beginAttempt(ctx, platformSSOAttempt(redirectURI, attempt))
	if err != nil {
		reportAuthenticationFailure(ctx, obs.RouteADEPlatformSSOStart, err, obs.CauseUnclassifiedInitiationFailure)
	}
	return result, err
}

func (service *Service) completePlatformSSO(ctx context.Context, redirectURI string, attempt uuid.UUID, state, code, browser string, settle func(pgx.Tx) error) error {
	return service.completeDeviceSignIn(ctx, platformSSOAttempt(redirectURI, attempt), state, code, browser, func(tx pgx.Tx, _ EnrolmentIdentity) error { return settle(tx) })
}
func (service *Service) completeDeviceSignIn(ctx context.Context, kind attemptKind, state, code, browser string, settle func(pgx.Tx, EnrolmentIdentity) error) error {
	claimed, verified, err := service.exchangeAttempt(ctx, kind, state, code, browser)
	if err == nil {
		err = storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			// Use the same identity admission as the enrolment portal, without
			// minting a portal session or granting any console rights.
			identity, err := lockOIDCIdentityForLogin(ctx, tx, claimed.connectionID, claimed.connection, verified.identity, nil, true)
			if err != nil {
				return err
			}
			if err := service.requireCurrentStartupBinding(ctx, tx, claimed.connectionID); err != nil {
				return err
			}
			// Share the group policy, not the switch that opens the web page.
			settings := runtimesettings.NewEnrolmentPageSettings(service.pool)
			groups, err := runtimesettings.EnrolmentPageSCIMGroups.Get(ctx, settings.InTx(tx))
			if err != nil {
				return unavailable(obs.CauseAdmissionCheckFailed)
			}
			refusal, err := CheckEnrolmentEntitlementTx(ctx, tx, identity.identityID, groups)
			if err != nil {
				return unavailable(obs.CauseAdmissionCheckFailed)
			}
			switch refusal {
			case audit.UserEnrolmentUserInactive:
				return unavailable(obs.CauseUserInactive)
			case "":
			default:
				return unavailable(obs.CauseAdmissionCheckFailed)
			}
			if strings.HasSuffix(kind.redirectURI, ADECallbackPath) {
				service.projectDisplay(ctx, tx, claimed.connectionID, identity, verified)
			}
			proof := enrolmentAuthorityDigest(service.startupBinding, claimed.connection, identity.userID, identity.identityID, verified.identity.Subject)
			if err := settle(tx, EnrolmentIdentity{UserID: identity.userID, IdentityID: identity.identityID, AuthorityDigest: proof}); err != nil {
				return err
			}
			// Check age after settlement has acquired the ADE row. An ID
			// token that expired while waiting cannot commit a continuation.
			now, err := storepkg.DatabaseNow(ctx, tx)
			if err != nil {
				return unavailable(obs.CauseDatabaseClockUnreadable)
			}
			if !strictlyBeforeTokenExpiry(now, verified.expiresAt) {
				return unavailable(obs.CauseIDTokenExpiredAtMint)
			}
			return nil
		})
	}
	if err != nil {
		route := obs.RouteADEPlatformSSOCallback
		if strings.HasSuffix(kind.redirectURI, ADECallbackPath) {
			route = obs.RouteADEWebCallback
		}
		reportAuthenticationFailure(ctx, route, err, obs.CauseUnclassifiedCompletionFailure)
		return ErrUnavailable
	}
	return nil
}

// StartPlatformSSO starts the browser exchange after ADE admits its start
// reference. The correlated OIDC cookie carries no device identity.
func (provider *PlatformSSOProvider) StartPlatformSSO(ctx context.Context, w http.ResponseWriter, attempt uuid.UUID) {
	service, err := provider.active(ctx)
	if err != nil {
		reportAuthenticationFailure(ctx, obs.RouteADEPlatformSSOStart, err, obs.CauseActiveAuthenticationUnavailable)
		http.Error(w, "Platform SSO identity provider is not configured or is unavailable.", http.StatusServiceUnavailable)
		return
	}
	result, err := service.beginPlatformSSO(ctx, provider.redirectURI, attempt)
	if errors.Is(err, ErrAdmissionExhausted) {
		http.Error(w, "Too many sign-in attempts. Try again later.", http.StatusTooManyRequests)
		return
	}
	if err != nil || result.URL == "" || result.BrowserCorrelation == "" {
		http.Error(w, "Platform SSO sign-in could not start. Restart enrolment to try again.", http.StatusServiceUnavailable)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: platformSSOOIDCCookie, Value: attempt.String() + "." + result.BrowserCorrelation,
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: int(DefaultLimits().AuthorizationAttemptLifetime / time.Second)})
	w.Header().Set("Location", result.URL)
	w.WriteHeader(http.StatusSeeOther)
}

// Callback verifies the provider exchange only after the ADE gate has proved
// that this browser still owns the live attempt. settle mints the continuation
// in the admission transaction and returns its publisher, called after commit.
// No provider token leaves the server.
func (provider *PlatformSSOProvider) Callback(w http.ResponseWriter, r *http.Request, ready func(uuid.UUID) bool, settle func(pgx.Tx, uuid.UUID) (func(), error)) {
	refuse := func() {
		http.Error(w, "Platform SSO sign-in was refused, expired or could not be verified. Restart enrolment to try again.", http.StatusForbidden)
	}
	reject := func(cause obs.AuthenticationCause) {
		reportHTTPAuthenticationFailure(r, obs.RouteADEPlatformSSOCallback, cause)
		refuse()
	}
	if r.Method != http.MethodGet || !emptyRequestBody(r) {
		reject(obs.CauseCallbackNavigationRejected)
		return
	}
	if len(r.RequestURI) > DefaultLimits().AuthorizationCallbackIngressBytes {
		reject(obs.CauseCallbackRequestTooLarge)
		return
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	state, stateOK := exactQueryValue(query, "state")
	code, codeOK := exactQueryValue(query, "code")
	switch {
	case err != nil || !onlyExpectedCallbackQuery(query):
		reject(obs.CauseCallbackQueryUnexpected)
		return
	case !stateOK:
		reject(obs.CauseCallbackStateParameterAbsent)
		return
	case !codeOK:
		reject(obs.CauseCallbackCodeParameterAbsent)
		return
	}
	cookie, found := exactCookieValue(r, platformSSOOIDCCookie)
	id, browser, separated := strings.Cut(cookie, ".")
	attempt, err := canonicalid.Read(id)
	if !found || !separated || err != nil {
		reject(obs.CauseCorrelationCookieAbsent)
		return
	}
	if !ready(attempt) {
		refuse()
		return
	}
	service, err := provider.active(r.Context())
	if err != nil {
		reportHTTPAuthenticationFailure(r, obs.RouteADEPlatformSSOCallback, obs.CauseActiveAuthenticationUnavailable)
		http.Error(w, "Platform SSO identity provider is unavailable.", http.StatusServiceUnavailable)
		return
	}
	var publish func()
	var settleErr error
	if err := service.completePlatformSSO(r.Context(), provider.redirectURI, attempt, state, code, browser, func(tx pgx.Tx) error {
		publish, settleErr = settle(tx, attempt)
		if settleErr == nil && publish == nil {
			settleErr = ErrUnavailable
		}
		return settleErr
	}); err != nil {
		if settleErr != nil && !errors.Is(settleErr, pgx.ErrNoRows) {
			http.Error(w, "Platform SSO enrolment is unavailable.", http.StatusServiceUnavailable)
		} else {
			refuse()
		}
		return
	}
	clearStepUpCookie(w, platformSSOOIDCCookie)
	publish()
}
