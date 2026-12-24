package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/oidcdb"
)

var (
	ErrHTTPForbidden = errors.New("OIDC Owner authority is unavailable")
	ErrHTTPConflict  = errors.New("OIDC configuration revision conflicts")
)

type HTTPSessions interface {
	AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error)
}

// HTTPConfiguration reads the connection. Its trust root is deployment
// configuration, so no route creates or changes one.
type HTTPConfiguration interface {
	Get(context.Context, auth.Session) (Connection, error)
}

type HTTPAuthentication interface {
	BeginAuthorization(context.Context) (AuthorizationRequest, error)
	CompleteAuthorization(context.Context, string, string, string) (GeneralSession, error)
	BeginStepUp(context.Context, uuid.UUID, uuid.UUID) (AuthorizationRequest, error)
	CompleteStepUp(context.Context, uuid.UUID, string, string, string) error
	CancelStepUp(context.Context, uuid.UUID, uuid.UUID, uuid.UUID) (StepUpCancellation, error)
}

type HTTPAuthenticationFactory interface {
	Active(context.Context) (HTTPAuthentication, error)
	SignInConfigured(context.Context) (bool, error)
}

type HTTPRoutesConfig struct {
	// WrapConnectionRead lets the application authenticate a delegated read of
	// the secret-safe connection summary. Standalone mounts use the Owner session.
	WrapConnectionRead func(http.HandlerFunc) http.Handler
	Sessions           HTTPSessions
	Configuration      HTTPConfiguration
	// Admission, when set, mounts the just-in-time admission policy routes.
	Admission           HTTPAdmission
	Authentication      HTTPAuthenticationFactory
	ExpectedOrigin      string
	SuccessRedirectPath string
	unavailable         *unavailableHTTPRoutesMarker
}

// unavailableHTTPRoutesMarker is the immutable process-custody state for a
// mounted OIDC surface whose production custody set is absent. It has no
// mutable fields and is private so callers cannot manufacture a second state.
type unavailableHTTPRoutesMarker struct{}

var unavailableOIDCRoutesMarker = &unavailableHTTPRoutesMarker{}

// NewUnavailableHTTPRoutesConfig keeps the OIDC paths mounted while preserving
// their browser and Owner-session validation. The marker-backed interfaces are
// never invoked by the handlers; they keep the route configuration complete and
// make accidental custody use fail closed as well.
func NewUnavailableHTTPRoutesConfig(sessions HTTPSessions, expectedOrigin string) *HTTPRoutesConfig {
	return &HTTPRoutesConfig{
		Sessions:            sessions,
		Configuration:       unavailableOIDCRoutesMarker,
		Authentication:      unavailableOIDCRoutesMarker,
		ExpectedOrigin:      expectedOrigin,
		SuccessRedirectPath: "/",
		unavailable:         unavailableOIDCRoutesMarker,
	}
}

func (*unavailableHTTPRoutesMarker) Get(context.Context, auth.Session) (Connection, error) {
	return Connection{}, ErrUnavailable
}

func (*unavailableHTTPRoutesMarker) SignInConfigured(context.Context) (bool, error) {
	return false, nil
}

func (*unavailableHTTPRoutesMarker) Active(context.Context) (HTTPAuthentication, error) {
	return nil, ErrUnavailable
}

// StartupBound reports that sign-in enforces the startup binding.
func (config HTTPRoutesConfig) StartupBound() bool {
	factory, ok := config.Authentication.(*StartupBoundAuthenticationFactory)
	return ok && factory != nil && config.unavailable == nil
}

func MountHTTPRoutes(router chi.Router, config HTTPRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Configuration == nil || config.Authentication == nil || !validHTTPOrigin(config.ExpectedOrigin) {
		return errors.New("OIDC HTTP routes require sessions, configuration, authentication, and a canonical HTTPS origin")
	}
	if config.SuccessRedirectPath == "" {
		config.SuccessRedirectPath = "/"
	}
	if !validLocalRedirectPath(config.SuccessRedirectPath) {
		return errors.New("OIDC callback success path must be an origin-relative path")
	}
	routes := httpRoutes{config: config}
	var connectionRead http.Handler = http.HandlerFunc(routes.getConnection)
	if config.WrapConnectionRead != nil {
		connectionRead = config.WrapConnectionRead(routes.getConnection)
	}
	router.Method(http.MethodGet, "/api/v1/oidc/connection", connectionRead)
	if config.Admission != nil {
		var admissionRead http.Handler = http.HandlerFunc(routes.getAdmission)
		if config.WrapConnectionRead != nil {
			admissionRead = config.WrapConnectionRead(routes.getAdmission)
		}
		router.Method(http.MethodGet, "/api/v1/oidc/admission", admissionRead)
		router.Put("/api/v1/oidc/admission", routes.putAdmission)
	}
	router.Get("/api/v1/auth/oidc/start", routes.start)
	router.Get("/api/v1/auth/oidc/callback", routes.callback)
	router.Post("/api/v1/session/step-up/identity-provider/start", routes.stepUpStart)
	router.Post("/api/v1/session/step-up/identity-provider/cancel", routes.stepUpCancel)
	return nil
}

type httpRoutes struct{ config HTTPRoutesConfig }

func (routes httpRoutes) getConnection(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerGET(request) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCConnection, obs.CauseOwnerRequestHeadersRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	session, ok := routes.authorizeOwnerRequest(writer, request, obs.RouteOIDCConnection)
	if !ok {
		return
	}
	if routes.config.unavailable == unavailableOIDCRoutesMarker {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCConnection, obs.CauseProcessCustodyConfigurationAbsent)
		writeHTTPError(writer, http.StatusServiceUnavailable, "unavailable")
		return
	}
	connection, err := routes.config.Configuration.Get(request.Context(), session)
	if errors.Is(err, ErrNotConfigured) {
		writeHTTPJSON(writer, http.StatusOK, OwnerConnectionResponse(nil))
		return
	}
	if err != nil {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCConnection, obs.CauseConfigurationReadFailed)
		writeConfigurationError(writer, err)
		return
	}
	writeHTTPJSON(writer, http.StatusOK, OwnerConnectionResponse(&connection))
}

func (routes httpRoutes) start(writer http.ResponseWriter, request *http.Request) {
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
	if routes.config.unavailable == unavailableOIDCRoutesMarker {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseProcessCustodyConfigurationAbsent)
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	service, err := routes.config.Authentication.Active(request.Context())
	if err != nil || service == nil {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseActiveAuthenticationUnavailable)
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	// BeginAuthorization has already reported the branch that refused; the
	// handler only names what it decided on top of that.
	result, err := service.BeginAuthorization(request.Context())
	if errors.Is(err, ErrAdmissionExhausted) {
		writeHTTPError(writer, http.StatusTooManyRequests, "authentication-unavailable")
		return
	}
	if err == nil && (result.URL == "" || result.BrowserCorrelation == "") {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCStart, obs.CauseAuthorizationRequestIncomplete)
	}
	if err != nil || result.URL == "" || result.BrowserCorrelation == "" {
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return
	}
	maxAge := int(DefaultLimits().AuthorizationAttemptLifetime / time.Second)
	http.SetCookie(writer, &http.Cookie{
		Name: "__Host-brewmdm-oidc-correlation", Value: result.BrowserCorrelation,
		Path: "/", Secure: true, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, MaxAge: maxAge,
	})
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Location", result.URL)
	writer.WriteHeader(http.StatusSeeOther)
}

func (routes httpRoutes) callback(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Referrer-Policy", "no-referrer")
	// A callback whose state names a step-up attempt this browser began (it
	// holds that attempt's own step-up cookie) is a step-up and never mints a
	// session. Any other callback, an abandoned step-up's cookie or not, is a
	// sign-in.
	if name, stepUpCookie, ok := stepUpCookieForCallback(request); ok {
		routes.stepUpCallback(writer, request, name, stepUpCookie)
		return
	}
	clearOIDCCorrelationCookie(writer)
	if !validCallbackNavigation(request) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseCallbackNavigationRejected)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	if len(request.RequestURI) > DefaultLimits().AuthorizationCallbackIngressBytes {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseCallbackRequestTooLarge)
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
		return
	}
	correlation, ok := exactCookieValue(request, "__Host-brewmdm-oidc-correlation")
	browserSignIn := ok && explicitlyAcceptsHTML(request)
	query := request.URL.Query()
	state, stateOK := exactQueryValue(query, "state")
	code, codeOK := exactQueryValue(query, "code")
	if !stateOK || !codeOK || !onlyExpectedCallbackQuery(query) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, callbackQueryRejection(stateOK, codeOK))
		writeSignInCallbackFailure(writer, browserSignIn, http.StatusBadRequest, "invalid-request")
		return
	}
	if !ok {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseCorrelationCookieAbsent)
		writeHTTPError(writer, http.StatusUnauthorized, "authentication-unavailable")
		return
	}
	if routes.config.unavailable == unavailableOIDCRoutesMarker {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseProcessCustodyConfigurationAbsent)
		writeSignInCallbackFailure(writer, browserSignIn, http.StatusUnauthorized, "authentication-unavailable")
		return
	}
	service, err := routes.config.Authentication.Active(request.Context())
	if err != nil || service == nil {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseActiveAuthenticationUnavailable)
		writeSignInCallbackFailure(writer, browserSignIn, http.StatusUnauthorized, "authentication-unavailable")
		return
	}
	// CompleteAuthorization has already reported the branch that refused; the
	// handler only names its own additional rejection.
	session, err := service.CompleteAuthorization(request.Context(), state, code, correlation)
	if err == nil && !validHTTPGeneralSession(session) {
		reportHTTPAuthenticationFailure(request, obs.RouteOIDCCallback, obs.CauseGeneralSessionInvalid)
	}
	if err != nil || !validHTTPGeneralSession(session) {
		writeSignInCallbackFailure(writer, browserSignIn, http.StatusUnauthorized, "authentication-unavailable")
		return
	}
	setOIDCSessionCookies(writer, session)
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Location", routes.config.SuccessRedirectPath)
	writer.WriteHeader(http.StatusSeeOther)
}

// An explicit HTML media range is a browser opt-in, not the wildcard sent
// by ordinary API clients. The caller already checked navigation metadata.
func explicitlyAcceptsHTML(request *http.Request) bool {
	for _, header := range request.Header.Values("Accept") {
		for _, value := range strings.Split(header, ",") {
			if strings.EqualFold(strings.TrimSpace(value), "text/html") {
				return true
			}
		}
	}
	return false
}

func writeSignInCallbackFailure(writer http.ResponseWriter, browserSignIn bool, status int, code string) {
	if !browserSignIn {
		writeHTTPError(writer, status, code)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	// An explicit empty fragment prevents the browser carrying a provider's
	// fragment through the redirect. No callback values form this Location.
	writer.Header().Set("Location", "/sign-in/error#")
	writer.WriteHeader(http.StatusSeeOther)
}

// callbackQueryRejection names which half of the authorization response was
// wrong. It reports only which parameter was absent or duplicated, never a
// value: state and code are both credential material.
func callbackQueryRejection(stateOK, codeOK bool) obs.AuthenticationCause {
	switch {
	case !stateOK:
		return obs.CauseCallbackStateParameterAbsent
	case !codeOK:
		return obs.CauseCallbackCodeParameterAbsent
	default:
		return obs.CauseCallbackQueryUnexpected
	}
}

func (routes httpRoutes) authorizeOwnerRequest(writer http.ResponseWriter, request *http.Request, route obs.Route) (auth.Session, bool) {
	// Only the connection read is wrapped, so a grant is admitted nowhere else.
	if actor, ok := auth.AdmittedAgent(request.Context()); ok {
		return actor, true
	}
	sessionToken, csrfToken, ok := httpCredentials(request)
	if !ok {
		reportHTTPAuthenticationFailure(request, route, obs.CauseOwnerCredentialsAbsent)
		writeHTTPError(writer, http.StatusUnauthorized, "authentication-unavailable")
		return auth.Session{}, false
	}
	session, err := routes.config.Sessions.AuthorizeSession(request.Context(), sessionToken, csrfToken, auth.GeneralSession)
	if auth.SessionOutage(err) {
		writeHTTPError(writer, http.StatusServiceUnavailable, "authentication-unavailable")
		return auth.Session{}, false
	}
	if err != nil || session.Scope != auth.GeneralSession || !validUUID(session.ID) || !validUUID(session.UserID) {
		reportHTTPAuthenticationFailure(request, route, obs.CauseOwnerSessionUnauthorized)
		writeHTTPError(writer, http.StatusUnauthorized, "authentication-unavailable")
		return auth.Session{}, false
	}
	return session, true
}

func (routes httpRoutes) validOwnerMutation(request *http.Request) bool {
	return request.Body != nil && len(request.TransferEncoding) == 0 &&
		exactHeader(request, "Content-Type", "application/json") &&
		exactHeader(request, "Origin", routes.config.ExpectedOrigin) &&
		exactHeader(request, "Sec-Fetch-Site", "same-origin") && exactHeader(request, "Sec-Fetch-Mode", "cors") &&
		!headerExists(request, "Content-Encoding")
}

func (routes httpRoutes) validOwnerGET(request *http.Request) bool {
	if _, agent := auth.AdmittedAgent(request.Context()); agent {
		// An admitted agent grant sends none of the browser transport headers.
		return emptyRequestBody(request) && len(request.URL.Query()) == 0 &&
			!headerExists(request, "Origin") && !headerExists(request, "Sec-Fetch-Site") && !headerExists(request, "Sec-Fetch-Mode") &&
			!headerExists(request, "Content-Type") && !headerExists(request, "Content-Encoding")
	}
	validOrigin := !headerExists(request, "Origin") || exactHeader(request, "Origin", routes.config.ExpectedOrigin)
	return emptyRequestBody(request) && len(request.URL.Query()) == 0 &&
		validOrigin && exactHeader(request, "Sec-Fetch-Site", "same-origin") &&
		exactHeader(request, "Sec-Fetch-Mode", "cors") && !headerExists(request, "Content-Type") && !headerExists(request, "Content-Encoding")
}

func decodeStrictJSON(raw []byte, target any) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return false
	}
	var trailing any
	return decoder.Decode(&trailing) == io.EOF
}

func connectionSummary(connection Connection) map[string]any {
	return map[string]any{
		"issuer": connection.Issuer, "clientId": connection.ClientID, "redirectUri": connection.RedirectURI,
		"jitEnabled": connection.JITEnabled, "revision": connection.ConfigRevision,
		"secretReferenceConfigured": validClientSecretBinding(ClientSecretBinding{Reference: connection.ClientSecretReference, VersionLocator: connection.ClientSecretVersionLocator}),
	}
}

// OwnerConnectionResponse is the server-owned secret-safe Owner connection
// response. A nil connection is the explicit unconfigured representation.
func OwnerConnectionResponse(connection *Connection) any {
	if connection == nil {
		return map[string]any{"connection": nil}
	}
	return map[string]any{"connection": connectionSummary(*connection)}
}

func writeConfigurationError(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrHTTPForbidden):
		writeHTTPError(writer, http.StatusForbidden, "forbidden")
	case errors.Is(err, ErrHTTPConflict):
		writeHTTPError(writer, http.StatusConflict, "conflict")
	case errors.Is(err, ErrConfiguration):
		writeHTTPError(writer, http.StatusBadRequest, "invalid-request")
	default:
		writeHTTPError(writer, http.StatusServiceUnavailable, "unavailable")
	}
}

func writeHTTPError(writer http.ResponseWriter, status int, code string) {
	writeHTTPJSON(writer, status, map[string]string{"error": code})
}

func writeHTTPJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

func validNavigation(request *http.Request, site string) bool {
	return emptyRequestBody(request) && exactHeader(request, "Sec-Fetch-Site", site) && exactHeader(request, "Sec-Fetch-Mode", "navigate") &&
		exactHeader(request, "Sec-Fetch-Dest", "document") && !headerExists(request, "Origin") && !headerExists(request, "Content-Type") && !headerExists(request, "Content-Encoding")
}

func validCallbackNavigation(request *http.Request) bool {
	if !emptyRequestBody(request) || !exactHeader(request, "Sec-Fetch-Mode", "navigate") || !exactHeader(request, "Sec-Fetch-Dest", "document") || headerExists(request, "Origin") || headerExists(request, "Content-Type") || headerExists(request, "Content-Encoding") {
		return false
	}
	sites := request.Header.Values("Sec-Fetch-Site")
	return len(sites) == 1 && (sites[0] == "cross-site" || sites[0] == "same-site" || sites[0] == "same-origin")
}

func emptyRequestBody(request *http.Request) bool {
	return (request.Body == nil || request.Body == http.NoBody) && request.ContentLength <= 0 && len(request.TransferEncoding) == 0
}

func exactHeader(request *http.Request, name, expected string) bool {
	values := request.Header.Values(name)
	return len(values) == 1 && values[0] == expected && !strings.Contains(values[0], ",")
}

func headerExists(request *http.Request, name string) bool {
	return len(request.Header.Values(name)) != 0
}

// callbackIgnoredQueryParameters are authorization-response parameters this
// handler never reads and never acts on. They are tolerated because real identity
// providers send them: Microsoft Entra always returns session_state, and returns
// client_info when the authorization request asked for it.
//
// Requiring exactly state and code rejected every live Entra sign-in with
// invalid-request while every unit test passed, because the tests only ever sent
// the two parameters the handler reads. Tolerated parameters are enumerated rather
// than blanket-allowed so an unrecognised one still fails closed and surfaces.
//
// `iss` (RFC 9207) is deliberately NOT here. When an issuer sends it, it MUST be
// validated against the expected issuer, and silently ignoring it would be worse
// than refusing the callback. Add it together with that validation, not before.
var callbackIgnoredQueryParameters = map[string]struct{}{
	"session_state": {},
	"client_info":   {},
}

// onlyExpectedCallbackQuery reports whether every authorization-response parameter
// is one this handler expects, appearing exactly once. state and code are validated
// for presence and content separately by exactQueryValue.
func onlyExpectedCallbackQuery(values url.Values) bool {
	for name, entries := range values {
		if len(entries) != 1 {
			return false
		}
		if name == "state" || name == "code" {
			continue
		}
		if _, ok := callbackIgnoredQueryParameters[name]; !ok {
			return false
		}
	}
	return true
}

func exactQueryValue(values url.Values, name string) (string, bool) {
	entries, ok := values[name]
	returnValue := ""
	if ok && len(entries) == 1 {
		returnValue = entries[0]
	}
	return returnValue, ok && len(entries) == 1 && returnValue != ""
}

func exactCookieValue(request *http.Request, name string) (string, bool) {
	var value string
	count := 0
	for _, cookie := range request.Cookies() {
		if cookie.Name == name {
			count++
			value = cookie.Value
		}
	}
	return value, count == 1 && value != ""
}

func httpCredentials(request *http.Request) ([]byte, []byte, bool) {
	sessionValue, sessionOK := exactCookieValue(request, "__Host-brewmdm-session")
	csrfValue, csrfOK := exactCookieValue(request, "__Host-brewmdm-csrf")
	csrfHeaders := request.Header.Values("X-CSRF-Token")
	if !sessionOK || !csrfOK || len(csrfHeaders) != 1 || strings.Contains(csrfHeaders[0], ",") || csrfHeaders[0] != csrfValue {
		return nil, nil, false
	}
	session, sessionOK := decodeCredential(sessionValue, browserauth.BrowserAuthGeneralSessionTokenBytes)
	csrf, csrfOK := decodeCredential(csrfValue, browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)
	return session, csrf, sessionOK && csrfOK && subtle.ConstantTimeCompare(session, csrf) != 1
}

func decodeCredential(value string, want uint64) ([]byte, bool) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return decoded, err == nil && base64.RawURLEncoding.EncodeToString(decoded) == value && uint64(len(decoded)) == want
}

func validUUID(value string) bool { return canonicalid.Valid(value) }

func clearOIDCCorrelationCookie(writer http.ResponseWriter) {
	http.SetCookie(writer, &http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
}

func validHTTPGeneralSession(session GeneralSession) bool {
	return session.ID != uuid.Nil && session.UserID != uuid.Nil && !session.AbsoluteExpiresAt.IsZero() &&
		uint64(len(session.SessionToken)) == browserauth.BrowserAuthGeneralSessionTokenBytes &&
		uint64(len(session.CSRFToken)) == browserauth.BrowserAuthGeneralSessionCsrfTokenBytes && subtle.ConstantTimeCompare(session.SessionToken, session.CSRFToken) != 1
}

func setOIDCSessionCookies(writer http.ResponseWriter, session GeneralSession) {
	// Activity extends the server's idle deadline, not the cookies. Keep
	// both credentials until the issued absolute end so the server can
	// reject an idle session and tell the browser why.
	expires := session.AbsoluteExpiresAt.UTC()
	http.SetCookie(writer, &http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(session.SessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: expires})
	http.SetCookie(writer, &http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(session.CSRFToken), Path: "/", Secure: true, SameSite: http.SameSiteStrictMode, Expires: expires}) //nolint:gosec // The browser CSRF cookie is deliberately script-readable.
}

func validHTTPOrigin(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Path == "" && parsed.RawQuery == "" && parsed.Fragment == "" && parsed.String() == value
}

func validLocalRedirectPath(value string) bool {
	return strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.ContainsAny(value, "\r\n")
}

// PostgresHTTPConfiguration owns the capability check around the connection
// read.
type PostgresHTTPConfiguration struct {
	pool *pgxpool.Pool
}

func NewPostgresHTTPConfiguration(pool *pgxpool.Pool) *PostgresHTTPConfiguration {
	return &PostgresHTTPConfiguration{pool: pool}
}

func (service *PostgresHTTPConfiguration) Get(ctx context.Context, session auth.Session) (Connection, error) {
	if !service.valid() {
		return Connection{}, ErrUnavailable
	}
	var result Connection
	err := storepkg.WithTx(ctx, service.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if session.AgentGrant != nil {
			// An admitted agent grant issued by an Owner is rechecked here.
			if auth.RequireAgentGrant(ctx, tx, session, authz.AccessRead, false) != nil {
				return ErrHTTPForbidden
			}
		} else if err := authorizeSessionCapability(ctx, tx, session, authz.AccessRead); err != nil {
			return err
		}
		row, err := oidcdb.New(tx).GetOIDCConnectionConfiguration(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotConfigured
		}
		if err != nil {
			return ErrUnavailable
		}
		result, err = connectionFromHTTPRow(row)
		return err
	})
	return result, err
}

func (service *PostgresHTTPConfiguration) valid() bool {
	return service != nil && service.pool != nil
}

func authorizeSessionCapability(ctx context.Context, tx pgx.Tx, session auth.Session, capability authz.Capability) error {
	userID, userErr := canonicalid.Read(session.UserID)
	sessionID, sessionErr := canonicalid.Read(session.ID)
	if tx == nil || userErr != nil || sessionErr != nil || session.Scope != auth.GeneralSession {
		return ErrHTTPForbidden
	}
	now, err := storepkg.DatabaseNow(ctx, tx)
	if err != nil || auth.RequireSessionCapability(ctx, tx, userID, sessionID, now, capability) != nil {
		return ErrHTTPForbidden
	}
	return nil
}

func connectionFromHTTPRow(row oidcdb.GetOIDCConnectionConfigurationRow) (Connection, error) {
	method, ok := parseTokenEndpointAuthMethod(row.TokenEndpointAuthMethod)
	if !ok || len(row.DiscoveryDocumentDigest) != sha256.Size || len(row.ConfigDigest) != sha256.Size {
		return Connection{}, ErrUnavailable
	}
	connection := Connection{Issuer: row.Issuer, ClientID: row.ClientID, ClientSecretReference: row.ClientSecretReference, ClientSecretVersionLocator: row.ClientSecretVersionLocator,
		RedirectURI: row.RedirectUri, DiscoveryDocumentURI: row.DiscoveryDocumentUri, AuthorizationEndpoint: row.AuthorizationEndpoint,
		TokenEndpoint: row.TokenEndpoint, TokenEndpointAuthMethod: method, JWKSURI: row.JwksUri, JITEnabled: row.JitEnabled, ConfigRevision: row.ConfigRevision}
	copy(connection.DiscoveryDocumentDigest[:], row.DiscoveryDocumentDigest)
	copy(connection.ConfigDigest[:], row.ConfigDigest)
	if !validPersistedConnectionConfig(connection) {
		return Connection{}, ErrUnavailable
	}
	return connection, nil
}

// ActiveConnectionAuthenticationFactory rebuilds the domain service from the
// exact active persisted configuration for every start and callback. Custody
// remains process-owned and immutable.
type ActiveConnectionAuthenticationFactory struct {
	pool                *pgxpool.Pool
	attemptKeyReference string
	attemptKeyCustody   AttemptKeyCustody
	random              io.Reader
	httpClient          *http.Client
	secrets             ClientSecretResolver
	sessions            GeneralSessionMinter
	auditor             audit.Appender
	admission           AuthorizationStartAdmission
}

func NewActiveConnectionAuthenticationFactory(pool *pgxpool.Pool, attemptKeyReference string, attemptKeys AttemptKeyCustody, randomSource io.Reader, httpClient *http.Client, secrets ClientSecretResolver, sessions GeneralSessionMinter, auditor audit.Appender, admission AuthorizationStartAdmission) *ActiveConnectionAuthenticationFactory {
	if randomSource == nil {
		randomSource = rand.Reader
	}
	return &ActiveConnectionAuthenticationFactory{pool: pool, attemptKeyReference: attemptKeyReference, attemptKeyCustody: attemptKeys, random: &synchronizedReader{reader: randomSource}, httpClient: httpClient, secrets: secrets, sessions: sessions, auditor: auditor, admission: admission}
}

func (factory *ActiveConnectionAuthenticationFactory) dependenciesReady() bool {
	return factory != nil && factory.pool != nil && validAttemptKeyReference(factory.attemptKeyReference) && factory.attemptKeyCustody != nil && factory.random != nil && factory.httpClient != nil && factory.secrets != nil && factory.sessions != nil && factory.auditor != nil && factory.admission != nil
}

// SignInConfigured validates local configuration without invoking custody or a provider.
func (factory *ActiveConnectionAuthenticationFactory) SignInConfigured(ctx context.Context) (bool, error) {
	if !factory.dependenciesReady() {
		return false, ErrUnavailable
	}
	_, err := NewConnectionConfigStore(factory.pool).Get(ctx)
	if errors.Is(err, ErrNotConfigured) {
		return false, nil
	}
	if err != nil {
		return false, ErrUnavailable
	}
	return true, nil
}

func (factory *ActiveConnectionAuthenticationFactory) Active(ctx context.Context) (HTTPAuthentication, error) {
	if !factory.dependenciesReady() {
		return nil, ErrUnavailable
	}
	connection, err := NewConnectionConfigStore(factory.pool).Get(ctx)
	if err != nil {
		return nil, ErrUnavailable
	}
	return NewService(ServiceConfig{
		Pool: factory.pool, Binding: ClientBinding{Issuer: connection.Issuer, ClientID: connection.ClientID, RedirectURI: connection.RedirectURI},
		AttemptKeyReference: factory.attemptKeyReference, AttemptKeyCustody: factory.attemptKeyCustody, Random: factory.random,
		HTTPClient: factory.httpClient, SecretResolver: factory.secrets, SessionMinter: factory.sessions, Auditor: factory.auditor, Admission: factory.admission,
	}), nil
}

type synchronizedReader struct {
	mu     sync.Mutex
	reader io.Reader
}

func (reader *synchronizedReader) Read(destination []byte) (int, error) {
	reader.mu.Lock()
	defer reader.mu.Unlock()
	return reader.reader.Read(destination)
}
