package oidc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// A step-up cookie carries "<session id>.<browser correlation>[.<return
// nonce>]" from the step-up start to the provider callback; the console sends
// every popup attempt with its own return nonce. It is
// SameSite=Lax so the provider's top-level redirect carries it, and HttpOnly
// so no script can read or plant it; the session cookies themselves are
// SameSite=Strict and do not arrive on that redirect. Each attempt has its
// own cookie, named from a digest of its state: the callback finds the cookie
// for the state it was given, so an abandoned step-up never intercepts a
// later sign-in and two tabs never overwrite each other's step-up.
const stepUpCookiePrefix = "__Host-brewmdm-oidc-step-up-"

// Both small step-up mutations carry at most one short selector.
const stepUpMutationBodyBytes = 256

func stepUpCookieName(state string) string {
	digest := sha256.Sum256([]byte("brewmdm.oidc-step-up-cookie/v1\x00" + state))
	return stepUpCookiePrefix + hex.EncodeToString(digest[:8])
}

// maxStepUpAttemptCookies bounds the step-up cookies one browser holds. A
// cookie whose attempt was abandoned (the prompt cancelled, the popup closed)
// stays until it expires, and each one rides on every request's Cookie header,
// so a new attempt clears the oldest beyond this bound. Four leaves room for
// a few tabs stepping up at once; an attempt whose cookie was cleared fails
// visibly at its callback and the user confirms again.
const maxStepUpAttemptCookies = 4

// stepUpAttemptCookies answers the names of the step-up cookies the request
// carries, in the order the browser sent them. Browsers send cookies of the
// same path oldest first (RFC 6265 section 5.4), so the first names are the
// oldest attempts.
func stepUpAttemptCookies(request *http.Request) []string {
	var names []string
	seen := map[string]bool{}
	for _, cookie := range request.Cookies() {
		if strings.HasPrefix(cookie.Name, stepUpCookiePrefix) && !seen[cookie.Name] {
			seen[cookie.Name] = true
			names = append(names, cookie.Name)
		}
	}
	return names
}

// validReturnNonce admits the console's per-attempt return nonce: base64url,
// 22 to 64 characters. It is echoed only on that attempt's return, where the
// console tab that began the attempt matches it.
func validReturnNonce(value string) bool {
	if len(value) < 22 || len(value) > 64 {
		return false
	}
	for _, character := range value {
		switch {
		case character >= 'A' && character <= 'Z', character >= 'a' && character <= 'z', character >= '0' && character <= '9', character == '-', character == '_':
		default:
			return false
		}
	}
	return true
}

// stepUpStart begins an identity-provider step-up for the signed-in SSO
// session. It answers the authorization URL as JSON, for the separate
// confirmation window. The console starts no attempt when the popup is blocked.
func (routes httpRoutes) stepUpStart(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerMutation(request) || len(request.URL.Query()) != 0 {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseOwnerMutationHeadersRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	if _, agent := auth.AdmittedAgent(request.Context()); agent {
		writeHTTPError(writer, http.StatusForbidden, "forbidden")
		return
	}
	// Confirmation changes the proof, not the browser session's lifetime.
	request = request.WithContext(auth.WithoutSessionRenewal(request.Context()))
	session, ok := routes.authorizeOwnerRequest(writer, request, obs.RouteOIDCStart)
	if !ok {
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, stepUpMutationBodyBytes+1))
	var body struct {
		ReturnNonce *string `json:"returnNonce"`
	}
	if err != nil || len(raw) > stepUpMutationBodyBytes || !decodeStrictJSON(raw, &body) || body.ReturnNonce != nil && !validReturnNonce(*body.ReturnNonce) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseOwnerMutationBodyRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if userErr != nil || sessionErr != nil {
		writeHTTPError(writer, http.StatusUnauthorized, "authentication-unavailable")
		return
	}
	if routes.config.unavailable == unavailableOIDCRoutesMarker {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseProcessCustodyConfigurationAbsent)
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	service, activeErr := routes.config.Authentication.Active(request.Context())
	if activeErr != nil || service == nil {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseActiveAuthenticationUnavailable)
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	result, err := service.BeginStepUp(request.Context(), userID, sessionID)
	switch {
	case errors.Is(err, ErrAdmissionExhausted):
		writeHTTPError(writer, http.StatusTooManyRequests, "authentication-unavailable")
		return
	case errors.Is(err, ErrStepUpNotSSO):
		// A passkey session steps up with its passkey, not here.
		writeHTTPError(writer, http.StatusForbidden, "step-up-unavailable")
		return
	case err != nil || result.URL == "" || result.BrowserCorrelation == "" || result.AttemptRef == uuid.Nil:
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	authorization, parseErr := url.Parse(result.URL)
	state := ""
	if parseErr == nil {
		state = authorization.Query().Get("state")
	}
	if state == "" {
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	value := sessionID.String() + "." + result.BrowserCorrelation
	if body.ReturnNonce != nil {
		value += "." + *body.ReturnNonce
	}
	name := stepUpCookieName(state)
	held := slices.DeleteFunc(stepUpAttemptCookies(request), func(held string) bool { return held == name })
	for len(held) > maxStepUpAttemptCookies-1 {
		clearStepUpCookie(writer, held[0])
		held = held[1:]
	}
	http.SetCookie(writer, &http.Cookie{
		Name: name, Value: value,
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(DefaultLimits().AuthorizationAttemptLifetime / time.Second),
	})
	writeHTTPJSON(writer, http.StatusOK, map[string]string{"authorizationUrl": result.URL, "attemptRef": result.AttemptRef.String()})
}

// stepUpCancel abandons only the named attempt, not the session's elevation.
// It uses the same-origin session and CSRF pair, never the callback cookie.
func (routes httpRoutes) stepUpCancel(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerMutation(request) || request.URL.RawQuery != "" {
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	if _, agent := auth.AdmittedAgent(request.Context()); agent || headerExists(request, "Authorization") {
		writeHTTPError(writer, http.StatusForbidden, "forbidden")
		return
	}
	request = request.WithContext(auth.WithoutSessionRenewal(request.Context()))
	session, ok := routes.authorizeOwnerRequest(writer, request, obs.RouteOIDCStart)
	if !ok {
		return
	}
	var body struct {
		AttemptRef string `json:"attemptRef"`
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, stepUpMutationBodyBytes+1))
	if err != nil || len(raw) > stepUpMutationBodyBytes || !decodeStrictJSON(raw, &body) || !canonicalid.Valid(body.AttemptRef) {
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	if routes.config.unavailable == unavailableOIDCRoutesMarker {
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	ctx := request.Context()
	service, err := routes.config.Authentication.Active(ctx)
	if err != nil || service == nil {
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	result, err := service.CancelStepUp(ctx, uuid.MustParse(session.UserID), uuid.MustParse(session.ID), uuid.MustParse(body.AttemptRef))
	switch {
	case errors.Is(err, errStepUpAttemptUnavailable):
		writeHTTPError(writer, http.StatusNotFound, "step-up-unavailable")
	case err != nil || result != StepUpCancellationConfirmed && result != StepUpAlreadySettled:
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
	default:
		writeHTTPJSON(writer, http.StatusOK, map[string]StepUpCancellation{"outcome": result})
	}
}

// stepUpCookieForCallback answers the step-up cookie of the attempt the
// callback's state names, if this browser holds one. A callback whose state
// is not a step-up of this browser is not a step-up.
//
// A provider may answer an error without the state it was sent. Such a
// callback is taken as this browser's step-up only when the browser holds
// exactly one step-up attempt and no sign-in attempt, so the waiting console
// tab hears the step-up ended instead of waiting until its timeout. The
// error can only end that attempt as cancelled: it never confirms one. Any
// other callback without state is a sign-in, which refuses it.
func stepUpCookieForCallback(request *http.Request) (string, string, bool) {
	query := request.URL.Query()
	if _, hasState := query["state"]; !hasState {
		return soleStepUpCookieForStatelessError(request, query)
	}
	state, ok := exactQueryValue(query, "state")
	if !ok {
		return "", "", false
	}
	name := stepUpCookieName(state)
	value, found := exactCookieValue(request, name)
	return name, value, found
}

func soleStepUpCookieForStatelessError(request *http.Request, query url.Values) (string, string, bool) {
	if _, refused := query["error"]; !refused {
		return "", "", false
	}
	for _, cookie := range request.Cookies() {
		if cookie.Name == "__Host-brewmdm-oidc-correlation" {
			return "", "", false
		}
	}
	held := stepUpAttemptCookies(request)
	if len(held) != 1 {
		return "", "", false
	}
	value, found := exactCookieValue(request, held[0])
	return held[0], value, found
}

// stepUpCallback completes a step-up and returns the browser to the console's
// step-up page with a closed outcome and the console's return nonce for the
// attempt, when it carried one. It never sets session cookies.
func (routes httpRoutes) stepUpCallback(writer http.ResponseWriter, request *http.Request, name, cookie string) {
	clearStepUpCookie(writer, name)
	outcome := routes.completeStepUpCallback(request, cookie)
	location := url.Values{"result": {string(outcome)}}
	if parts := strings.Split(cookie, "."); len(parts) == 3 && validReturnNonce(parts[2]) {
		location.Set("nonce", parts[2])
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Location", StepUpCompletePath+"?"+location.Encode())
	writer.WriteHeader(http.StatusSeeOther)
}

func (routes httpRoutes) completeStepUpCallback(request *http.Request, cookie string) StepUpOutcome {
	if !validCallbackNavigation(request) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseCallbackNavigationRejected)
		return StepUpFailed
	}
	if len(request.RequestURI) > DefaultLimits().AuthorizationCallbackIngressBytes {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseCallbackRequestTooLarge)
		return StepUpFailed
	}
	query := request.URL.Query()
	if _, refused := query["error"]; refused {
		// The user cancelled, or the provider refused the re-authentication.
		return StepUpCancelled
	}
	state, stateOK := exactQueryValue(query, "state")
	code, codeOK := exactQueryValue(query, "code")
	if !stateOK || !codeOK || !onlyExpectedCallbackQuery(query) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, callbackQueryRejection(stateOK, codeOK))
		return StepUpFailed
	}
	parts := strings.Split(cookie, ".")
	sessionText, correlation := parts[0], ""
	if len(parts) >= 2 {
		correlation = parts[1]
	}
	sessionID, err := canonicalid.Read(sessionText)
	if len(parts) < 2 || len(parts) > 3 || err != nil || correlation == "" {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseCorrelationCookieAbsent)
		return StepUpFailed
	}
	if routes.config.unavailable == unavailableOIDCRoutesMarker {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseProcessCustodyConfigurationAbsent)
		return StepUpFailed
	}
	service, err := routes.config.Authentication.Active(request.Context())
	if err != nil || service == nil {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseActiveAuthenticationUnavailable)
		return StepUpFailed
	}
	switch err := service.CompleteStepUp(request.Context(), sessionID, state, code, correlation); {
	case err == nil:
		return StepUpConfirmed
	case errors.Is(err, ErrStepUpAuthTimeMissing):
		return StepUpAuthTimeMissing
	default:
		return StepUpFailed
	}
}

func clearStepUpCookie(writer http.ResponseWriter, name string) {
	http.SetCookie(writer, &http.Cookie{Name: name, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
}
