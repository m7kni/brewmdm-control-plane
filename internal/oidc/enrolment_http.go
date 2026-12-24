package oidc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// EnrolmentPagePath is the public page people enrol their own Mac on.
const EnrolmentPagePath = "/enrol"

// EnrolmentCallbackPath is the registered portal-only redirect on the public origin.
const EnrolmentCallbackPath = string(obs.RouteUserEnrolmentCallback)

// EnrolmentSessionCookie carries the enrolment page session. It is HttpOnly and
// SameSite=Lax: the page is opened by the provider's redirect, and every
// mutation it authorises also requires this origin.
const EnrolmentSessionCookie = "__Host-brewmdm-enrolment"

// EnrolmentOutcome is the closed result the callback reports to the page. It
// never says why a person was refused.
type EnrolmentOutcome string

const (
	EnrolmentSignedIn  EnrolmentOutcome = "signed-in"
	EnrolmentRefused   EnrolmentOutcome = "refused"
	EnrolmentCancelled EnrolmentOutcome = "cancelled"
	EnrolmentFailed    EnrolmentOutcome = "failed"
)

// Each attempt has its own cookie, named from a digest of its state, so
// separate portal tabs cannot overwrite each other's correlation.
const enrolmentCookiePrefix = "__Host-brewmdm-oidc-enrol-"

func enrolmentCookieName(state string) string {
	digest := sha256.Sum256([]byte("brewmdm.oidc-enrolment-cookie/v1\x00" + state))
	return enrolmentCookiePrefix + hex.EncodeToString(digest[:8])
}

// enrolmentAuthentication is the enrolment half of the active provider
// service.
type enrolmentAuthentication interface {
	BeginEnrolment(context.Context) (AuthorizationRequest, error)
	CompleteEnrolment(context.Context, string, string, string, EnrolmentSignIns) (EnrolmentSession, error)
	CancelEnrolment(context.Context, string, string, EnrolmentSignIns) error
}

// EnrolmentHTTP holds the portal's ceremony. Its callback cannot open a
// console session or confirm a step-up.
type EnrolmentHTTP struct {
	authentication HTTPAuthenticationFactory
	recorder       EnrolmentSignIns
}

func NewEnrolmentHTTP(authentication HTTPAuthenticationFactory, recorder EnrolmentSignIns) (*EnrolmentHTTP, error) {
	if authentication == nil || recorder == nil {
		return nil, ErrUnavailable
	}
	return &EnrolmentHTTP{authentication: authentication, recorder: recorder}, nil
}

func (routes *EnrolmentHTTP) activeEnrolment(request *http.Request, route obs.Route) (enrolmentAuthentication, bool) {
	service, err := routes.authentication.Active(request.Context())
	if err != nil || service == nil {
		reportHTTPAuthenticationFailure(request, route, obs.CauseActiveAuthenticationUnavailable)
		return nil, false
	}
	enrolment, ok := service.(enrolmentAuthentication)
	return enrolment, ok
}

// Start handles a same-origin navigation from the portal.
func (routes *EnrolmentHTTP) Start(writer http.ResponseWriter, request *http.Request) {
	if !validNavigation(request, "same-origin") {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseNavigationHeadersRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	if len(request.URL.Query()) != 0 {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseStartQueryUnexpected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	if open, err := routes.recorder.EnrolmentOpen(request.Context()); err != nil || !open {
		redirectToEnrolmentPage(writer, EnrolmentRefused)
		return
	}
	service, ok := routes.activeEnrolment(request, obs.RouteOIDCStart)
	if !ok {
		redirectToEnrolmentPage(writer, EnrolmentFailed)
		return
	}
	result, err := service.BeginEnrolment(request.Context())
	if errors.Is(err, ErrAdmissionExhausted) {
		writeHTTPError(writer, http.StatusTooManyRequests, "authentication-unavailable")
		return
	}
	if err != nil || result.URL == "" || result.BrowserCorrelation == "" {
		redirectToEnrolmentPage(writer, EnrolmentFailed)
		return
	}
	authorization, err := url.Parse(result.URL)
	state := ""
	if err == nil {
		state = authorization.Query().Get("state")
	}
	if state == "" {
		redirectToEnrolmentPage(writer, EnrolmentFailed)
		return
	}
	name := enrolmentCookieName(state)
	held := slices.DeleteFunc(enrolmentAttemptCookies(request), func(held string) bool { return held == name })
	for len(held) > maxStepUpAttemptCookies-1 {
		clearStepUpCookie(writer, held[0])
		held = held[1:]
	}
	http.SetCookie(writer, &http.Cookie{
		Name: name, Value: result.BrowserCorrelation, Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: int(DefaultLimits().AuthorizationAttemptLifetime / time.Second),
	})
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Location", result.URL)
	writer.WriteHeader(http.StatusSeeOther)
}

func enrolmentAttemptCookies(request *http.Request) []string {
	var names []string
	for _, cookie := range request.Cookies() {
		if strings.HasPrefix(cookie.Name, enrolmentCookiePrefix) && !slices.Contains(names, cookie.Name) {
			names = append(names, cookie.Name)
		}
	}
	return names
}

// enrolmentCookieForCallback answers the enrolment cookie of the attempt the
// callback's state names, if this browser holds one.
func enrolmentCookieForCallback(request *http.Request) (string, string, bool) {
	state, ok := exactQueryValue(request.URL.Query(), "state")
	if !ok {
		return "", "", false
	}
	name := enrolmentCookieName(state)
	value, found := exactCookieValue(request, name)
	return name, value, found
}

// Callback completes only a portal attempt with the matching browser cookie.
func (routes *EnrolmentHTTP) Callback(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Referrer-Policy", "no-referrer")
	if len(request.RequestURI) > DefaultLimits().AuthorizationCallbackIngressBytes {
		reportHTTPAuthenticationFailure(request, obs.RouteUserEnrolmentCallback, obs.CauseCallbackRequestTooLarge)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	name, correlation, ok := enrolmentCookieForCallback(request)
	if !ok {
		reportHTTPAuthenticationFailure(request, obs.RouteUserEnrolmentCallback, obs.CauseCorrelationCookieAbsent)
		writeHTTPError(writer, http.StatusUnauthorized, "authentication-unavailable")
		return
	}
	clearStepUpCookie(writer, name)
	session, outcome := routes.completeEnrolmentCallback(request, correlation)
	if outcome == EnrolmentSignedIn {
		http.SetCookie(writer, &http.Cookie{
			Name: EnrolmentSessionCookie, Value: session.Token, Path: "/", Secure: true, HttpOnly: true,
			SameSite: http.SameSiteLaxMode, Expires: session.ExpiresAt,
		})
	}
	redirectToEnrolmentPage(writer, outcome)
}

func (routes *EnrolmentHTTP) completeEnrolmentCallback(request *http.Request, correlation string) (EnrolmentSession, EnrolmentOutcome) {
	if !validCallbackNavigation(request) {
		reportHTTPAuthenticationFailure(request, obs.RouteUserEnrolmentCallback, obs.CauseCallbackNavigationRejected)
		return EnrolmentSession{}, EnrolmentFailed
	}
	query := request.URL.Query()
	state, stateOK := exactQueryValue(query, "state")
	if _, refused := query["error"]; refused {
		_, errorOK := exactQueryValue(query, "error")
		_, hasCode := query["code"]
		if !stateOK || !errorOK || hasCode {
			return EnrolmentSession{}, EnrolmentFailed
		}
		service, ok := routes.activeEnrolment(request, obs.RouteUserEnrolmentCallback)
		if !ok || service.CancelEnrolment(request.Context(), state, correlation, routes.recorder) != nil {
			return EnrolmentSession{}, EnrolmentFailed
		}
		return EnrolmentSession{}, EnrolmentCancelled
	}
	code, codeOK := exactQueryValue(query, "code")
	if !stateOK || !codeOK || !onlyExpectedCallbackQuery(query) {
		reportHTTPAuthenticationFailure(request, obs.RouteUserEnrolmentCallback, callbackQueryRejection(stateOK, codeOK))
		return EnrolmentSession{}, EnrolmentFailed
	}
	service, ok := routes.activeEnrolment(request, obs.RouteUserEnrolmentCallback)
	if !ok {
		return EnrolmentSession{}, EnrolmentFailed
	}
	session, err := service.CompleteEnrolment(request.Context(), state, code, correlation, routes.recorder)
	switch {
	case err != nil:
		return EnrolmentSession{}, EnrolmentFailed
	case session.Token == "":
		return EnrolmentSession{}, EnrolmentRefused
	default:
		return session, EnrolmentSignedIn
	}
}

func redirectToEnrolmentPage(writer http.ResponseWriter, outcome EnrolmentOutcome) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Location", EnrolmentPagePath+"?"+url.Values{"result": {string(outcome)}}.Encode())
	writer.WriteHeader(http.StatusSeeOther)
}
