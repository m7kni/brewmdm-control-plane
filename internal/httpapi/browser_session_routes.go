package httpapi

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type browserSessionStore interface {
	GetBrowserSession(context.Context, []byte, []byte) (auth.BrowserSessionView, error)
	RefreshBrowserSession(context.Context, []byte, []byte) (auth.Session, auth.BrowserSessionView, error)
	LogoutBrowserSession(context.Context, []byte, []byte) error
	SessionElevation(context.Context, []byte, []byte) (auth.SessionElevation, error)
	EndSessionElevation(context.Context, []byte, []byte) (auth.SessionElevation, error)
}

// protectedRelayEligibility is supplied by the mounted declaration writer.
type protectedRelayEligibility interface {
	ProtectedRelayWriteEligible(context.Context, auth.Session) bool
}

type browserSessionRoutesTestConfig struct {
	Store                  browserSessionStore
	ExpectedOrigin         string
	ProtectedRelayWriter   protectedRelayEligibility
	DeviceErasureMounted   bool
	AppleMDMDisabled       bool
	LinuxEnrolmentDisabled bool
	DeviceGroupScopes      DeviceGroupScopeResolver
	// OIDCOnly serves the session projection without its passkey and
	// recovery members.
	OIDCOnly bool
}

// MountBrowserSessionRoutes mounts the browser session surface
// against the concrete authentication authorities.
func MountBrowserSessionRoutes(router chi.Router, store *auth.Store, expectedOrigin string) error {
	if store == nil {
		return errors.New("browser session routes require a session store")
	}
	return mountBrowserSessionRoutes(router, browserSessionRoutesTestConfig{Store: store, ExpectedOrigin: expectedOrigin})
}

func mountBrowserSessionRoutesForTest(router chi.Router, config browserSessionRoutesTestConfig) error {
	return mountBrowserSessionRoutes(router, config)
}

func mountBrowserSessionRoutes(router chi.Router, config browserSessionRoutesTestConfig) error {
	if router == nil || config.Store == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("browser session routes require a store and canonical HTTPS origin")
	}
	routes := browserSessionRoutes{
		store: config.Store, expectedOrigin: config.ExpectedOrigin,
		oidcOnly: config.OIDCOnly, deviceErasureMounted: config.DeviceErasureMounted, protectedRelayWriter: config.ProtectedRelayWriter,
		deviceGroupScopes:      config.DeviceGroupScopes,
		appleMDMDisabled:       config.AppleMDMDisabled,
		linuxEnrolmentDisabled: config.LinuxEnrolmentDisabled,
	}
	router.Get("/api/v1/session", routes.session)
	router.Post("/api/v1/session/refresh", routes.refresh)
	router.Post("/api/v1/session/logout", routes.logout)
	router.Get("/api/v1/session/step-up", routes.elevation)
	router.Post("/api/v1/session/step-up/end", routes.endElevation)
	return nil
}

type browserSessionRoutes struct {
	store                  browserSessionStore
	expectedOrigin         string
	oidcOnly               bool
	deviceErasureMounted   bool
	appleMDMDisabled       bool
	linuxEnrolmentDisabled bool
	protectedRelayWriter   protectedRelayEligibility
	deviceGroupScopes      DeviceGroupScopeResolver
}

// A session describes each grant separately without exposing group membership.
type sessionAssignment struct {
	ID           string             `json:"id"`
	Role         authz.Role         `json:"role,omitempty"`
	CustomRoleID string             `json:"customRoleId,omitempty"`
	Limited      bool               `json:"limited"`
	Capabilities []authz.Capability `json:"capabilities"`
}

type browserSessionResponse struct {
	Assignments   []sessionAssignment `json:"assignments,omitempty"`
	Authenticated bool                `json:"authenticated"`
	UserID        *string             `json:"userId"`
	DisplayName   *string             `json:"displayName"`
	Role          *authz.Role         `json:"role"`
	Capabilities  []authz.Capability  `json:"capabilities"`
	Scope         *authz.SessionScope `json:"scope"`
	// OwnerAuthority is true exactly when the session holds the Owner role.
	// The console reads it for structural Owner-only actions instead of
	// comparing a role name, so a custom role is judged by capability.
	OwnerAuthority    bool    `json:"ownerAuthority"`
	IdleExpiresAt     *string `json:"idleExpiresAt"`
	AbsoluteExpiresAt *string `json:"absoluteExpiresAt"`

	AppleMDMDisabled            bool `json:"appleMDMDisabled,omitempty"`
	LinuxEnrolmentDisabled      bool `json:"linuxEnrolmentDisabled,omitempty"`
	DeviceDataErasureAuthority  bool `json:"deviceDataErasureAuthority,omitempty"`
	ProtectedRelayWriteEligible bool `json:"protectedRelayWriteEligible,omitempty"`
	// DeviceGroupScoped warns that a grant has limits. For mixed scopes,
	// navigation must check the complete requirements on each assignment.
	DeviceGroupScoped bool `json:"deviceGroupScoped,omitempty"`
	// EndReason is present only on an anonymous view whose presented
	// credentials name a session that ended on its own (#1567).
	EndReason *auth.SessionEndReason `json:"endReason,omitempty"`
}

// oidcSessionResponse is the projection the served composition answers with.
// Elevated mode has its own read.
type oidcSessionResponse struct {
	Assignments       []sessionAssignment    `json:"assignments,omitempty"`
	Authenticated     bool                   `json:"authenticated"`
	UserID            *string                `json:"userId"`
	DisplayName       *string                `json:"displayName"`
	Role              *authz.Role            `json:"role"`
	Capabilities      []authz.Capability     `json:"capabilities"`
	Scope             *authz.SessionScope    `json:"scope"`
	OwnerAuthority    bool                   `json:"ownerAuthority"`
	IdleExpiresAt     *string                `json:"idleExpiresAt"`
	AbsoluteExpiresAt *string                `json:"absoluteExpiresAt"`
	EndReason         *auth.SessionEndReason `json:"endReason,omitempty"`

	AppleMDMDisabled            bool `json:"appleMDMDisabled,omitempty"`
	LinuxEnrolmentDisabled      bool `json:"linuxEnrolmentDisabled,omitempty"`
	DeviceDataErasureAuthority  bool `json:"deviceDataErasureAuthority,omitempty"`
	ProtectedRelayWriteEligible bool `json:"protectedRelayWriteEligible,omitempty"`
	DeviceGroupScoped           bool `json:"deviceGroupScoped,omitempty"`
}

func (routes browserSessionRoutes) session(writer http.ResponseWriter, request *http.Request) {
	if !routes.validSessionGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var sessionToken, csrfToken []byte
	proofSupplied := headerPresent(request, "X-CSRF-Token")
	if proofSupplied {
		var ok bool
		sessionToken, csrfToken, ok = requiredBrowserCredentials(request)
		if !ok {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
			return
		}
	} else {
		sessionToken, csrfToken = optionalBrowserCredentials(request)
	}
	view, err := routes.store.GetBrowserSession(request.Context(), sessionToken, csrfToken)
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	response, ok := routes.browserSessionProjection(view)
	if !ok {
		writeFailure(writer, FailureSet{Dependency: errInvalidSessionResult})
		return
	}
	// A cookie-only read still returns its normal session view, but does not
	// advertise writer eligibility without the matching CSRF header.
	if proofSupplied && view.Authenticated && view.SessionID != "" {
		response.ProtectedRelayWriteEligible = routes.protectedRelayWriteEligible(request, auth.Session{
			ID: view.SessionID, UserID: view.UserID, Scope: view.Scope,
		})
	}
	if view.Authenticated && routes.deviceGroupScopes != nil && len(sessionToken) > 0 {
		if op, ok := sessionScopeOperation(response.Capabilities); ok {
			verdict, err := routes.deviceGroupScopes.DeviceGroupScope(request.Context(), sessionToken, op)
			if err != nil {
				writeFailure(writer, FailureSet{Dependency: err})
				return
			}
			response.DeviceGroupScoped = (response.DeviceGroupScoped || verdict.Restricted) && !hasAdministrativeAssignment(response.Assignments)
		}
	}
	writeNoStoreJSON(writer, http.StatusOK, routes.project(response))
}

func sessionScopeOperation(capabilities []authz.Capability) (auth.Operation, bool) {
	if len(capabilities) == 0 {
		return auth.Operation{}, false
	}
	clauses := make([]auth.Requirement, 0, len(capabilities))
	for _, capability := range capabilities {
		if !authz.ValidCapability(capability) || capability == authz.ManageAuthenticators {
			continue
		}
		clauses = append(clauses, auth.Requirement{All: []authz.Capability{capability}})
	}
	if len(clauses) == 0 {
		return auth.Operation{}, false
	}
	return auth.Operation{Key: "session.scope-check", AnyOf: clauses}, true
}

func (routes browserSessionRoutes) protectedRelayWriteEligible(request *http.Request, session auth.Session) bool {
	return routes.protectedRelayWriter != nil && !headerPresent(request, "Authorization") &&
		routes.protectedRelayWriter.ProtectedRelayWriteEligible(request.Context(), session)
}

// project is the session projection this composition serves.
func (routes browserSessionRoutes) project(response browserSessionResponse) any {
	if !routes.oidcOnly {
		return response
	}
	return oidcSessionResponse{
		Assignments: response.Assignments, Authenticated: response.Authenticated, UserID: response.UserID, DisplayName: response.DisplayName, Role: response.Role,
		Capabilities: response.Capabilities, Scope: response.Scope, OwnerAuthority: response.OwnerAuthority, IdleExpiresAt: response.IdleExpiresAt,
		AbsoluteExpiresAt: response.AbsoluteExpiresAt, EndReason: response.EndReason,
		AppleMDMDisabled:            response.AppleMDMDisabled,
		LinuxEnrolmentDisabled:      response.LinuxEnrolmentDisabled,
		DeviceDataErasureAuthority:  response.DeviceDataErasureAuthority,
		ProtectedRelayWriteEligible: response.ProtectedRelayWriteEligible,
		DeviceGroupScoped:           response.DeviceGroupScoped,
	}
}

func (routes browserSessionRoutes) refresh(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !routes.readEmptyBody(writer, request) {
		return
	}
	sessionToken, csrfToken, ok := requiredBrowserCredentials(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	session, view, err := routes.store.RefreshBrowserSession(request.Context(), sessionToken, csrfToken)
	if err != nil {
		writeBrowserSessionFailure(writer, err)
		return
	}
	projection, valid := routes.browserSessionProjection(view)
	if !valid || !validRefreshSession(session, view) {
		writeFailure(writer, FailureSet{Dependency: errInvalidSessionResult})
		return
	}
	projection.ProtectedRelayWriteEligible = routes.protectedRelayWriteEligible(request, session)
	if routes.deviceGroupScopes != nil {
		if op, ok := sessionScopeOperation(projection.Capabilities); ok {
			verdict, err := routes.deviceGroupScopes.DeviceGroupScope(request.Context(), sessionToken, op)
			if err != nil {
				writeFailure(writer, FailureSet{Dependency: err})
				return
			}
			projection.DeviceGroupScoped = (projection.DeviceGroupScoped || verdict.Restricted) && !hasAdministrativeAssignment(projection.Assignments)
		}
	}
	credentials := auth.SessionCredentials{SessionToken: sessionToken, CSRFToken: csrfToken}
	if routes.oidcOnly {
		// Match OIDC sign-in: the server enforces idle expiry independently
		// of the cookie, and refresh cannot extend the absolute ceiling.
		setSessionCookies(writer, credentials, session.ExpiresAt, 0)
	} else {
		setSessionCookies(writer, credentials, session.IdleExpiresAt, session.IdleRemaining)
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"session": routes.project(projection)})
}

func (routes browserSessionRoutes) logout(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !routes.readEmptyBody(writer, request) {
		return
	}
	sessionToken, csrfToken, ok := requiredBrowserCredentials(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	if err := routes.store.LogoutBrowserSession(request.Context(), sessionToken, csrfToken); err != nil {
		writeBrowserSessionFailure(writer, err)
		return
	}
	clearBrowserSessionCookies(writer)
	writeNoStoreJSON(writer, http.StatusOK, map[string]string{"status": "logged-out"})
}

// elevation answers the session's elevated mode (#1550 AC7): how it steps up
// and, while its proof is inside the window, when the window closes.
func (routes browserSessionRoutes) elevation(writer http.ResponseWriter, request *http.Request) {
	if !routes.validCredentialGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	sessionToken, csrfToken, ok := requiredBrowserCredentials(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	elevation, err := routes.store.SessionElevation(request.Context(), sessionToken, csrfToken)
	if err != nil {
		writeBrowserSessionFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, sessionElevationProjection(elevation))
}

// endElevation ends elevated mode now. The session stays signed in.
func (routes browserSessionRoutes) endElevation(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if !routes.readEmptyBody(writer, request) {
		return
	}
	sessionToken, csrfToken, ok := requiredBrowserCredentials(request)
	if !ok {
		writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
		return
	}
	elevation, err := routes.store.EndSessionElevation(request.Context(), sessionToken, csrfToken)
	if err != nil {
		writeBrowserSessionFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, sessionElevationProjection(elevation))
}

func sessionElevationProjection(elevation auth.SessionElevation) map[string]any {
	var until any
	if elevation.ElevatedUntil != nil {
		until = elevation.ElevatedUntil.UTC().Format(time.RFC3339Nano)
	}
	return map[string]any{"method": string(elevation.Method), "elevatedUntil": until, "windowSeconds": int64(elevation.Window / time.Second)}
}

func (routes browserSessionRoutes) validSessionGET(request *http.Request) bool {
	return validBrowserSessionGET(request, routes.expectedOrigin)
}

func validBrowserSessionGET(request *http.Request, expectedOrigin string) bool {
	if request == nil || request.Body == nil || request.ContentLength > 0 || len(request.TransferEncoding) != 0 || len(request.URL.Query()) != 0 {
		return false
	}
	if len(request.Header.Values("Content-Type")) != 0 || len(request.Header.Values("Content-Encoding")) != 0 || len(request.Header.Values("Idempotency-Key")) != 0 {
		return false
	}
	origins := request.Header.Values("Origin")
	if len(origins) != 0 && !exactSingletonHeader(request, "Origin", expectedOrigin) {
		return false
	}
	return exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") && exactSingletonHeader(request, "Sec-Fetch-Mode", "cors")
}

func (routes browserSessionRoutes) validCredentialGET(request *http.Request) bool {
	return routes.validSessionGET(request)
}

func (routes browserSessionRoutes) validMutation(request *http.Request) bool {
	if request == nil || request.Body == nil || len(request.TransferEncoding) != 0 || len(request.URL.Query()) != 0 || len(request.Header.Values("Content-Encoding")) != 0 ||
		!exactSingletonHeader(request, "Content-Type", "application/json") || !exactSingletonHeader(request, "Origin", routes.expectedOrigin) ||
		!exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") || !exactSingletonHeader(request, "Sec-Fetch-Mode", "cors") {
		return false
	}
	return len(request.Header.Values("Idempotency-Key")) == 0
}

func (routes browserSessionRoutes) readEmptyBody(writer http.ResponseWriter, request *http.Request) bool {
	_, ok := routes.strictBody(writer, request, emptyObject)
	return ok
}

func (routes browserSessionRoutes) strictBody(writer http.ResponseWriter, request *http.Request, schema strictObject) (map[string]json.RawMessage, bool) {
	limit := int64(browserauth.BrowserAuthOuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	fields, err := decodeStrictObject(body, schema)
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return nil, false
	}
	return fields, true
}

func optionalBrowserCredentials(request *http.Request) ([]byte, []byte) {
	if request == nil {
		return nil, nil
	}
	sessionToken, csrfToken, ok := browserCookiePair(request)
	if !ok {
		return nil, nil
	}
	return sessionToken, csrfToken
}

func browserCookiePair(request *http.Request) ([]byte, []byte, bool) {
	var sessionValue, csrfValue string
	var sessionCount, csrfCount int
	for _, cookie := range request.Cookies() {
		switch cookie.Name {
		case "__Host-brewmdm-session":
			sessionCount++
			sessionValue = cookie.Value
		case "__Host-brewmdm-csrf":
			csrfCount++
			csrfValue = cookie.Value
		}
	}
	if sessionCount != 1 || csrfCount != 1 {
		return nil, nil, false
	}
	sessionToken, ok := decodeOwnerEnrollmentCookie(sessionValue, generatedBrowserAuthLimits().GeneralSessionTokenBytes)
	if !ok {
		return nil, nil, false
	}
	csrfToken, ok := decodeOwnerEnrollmentCookie(csrfValue, generatedBrowserAuthLimits().GeneralSessionCSRFTokenBytes)
	if !ok {
		return nil, nil, false
	}
	return sessionToken, csrfToken, true
}

func requiredBrowserCredentials(request *http.Request) ([]byte, []byte, bool) {
	sessionToken, csrfToken, ok := browserCookiePair(request)
	if !ok {
		return nil, nil, false
	}
	header, ok := exactSingletonHeaderValue(request, "X-CSRF-Token")
	if !ok {
		return nil, nil, false
	}
	presented, ok := decodeOwnerEnrollmentCookie(header, generatedBrowserAuthLimits().GeneralSessionCSRFTokenBytes)
	if !ok || subtle.ConstantTimeCompare(presented, csrfToken) != 1 || subtle.ConstantTimeCompare(sessionToken, csrfToken) == 1 {
		return nil, nil, false
	}
	return sessionToken, csrfToken, true
}

func hasAdministrativeAssignment(assignments []sessionAssignment) bool {
	return slices.ContainsFunc(assignments, func(a sessionAssignment) bool {
		return !a.Limited && slices.Contains(authz.AdministrativePresets(), a.Role)
	})
}

func (routes browserSessionRoutes) browserSessionProjection(view auth.BrowserSessionView) (browserSessionResponse, bool) {
	if !view.Authenticated {
		response := browserSessionResponse{Capabilities: []authz.Capability{}}
		switch view.EndReason {
		case "":
		case auth.SessionEndedIdleTimeout, auth.SessionEndedAbsoluteLifetime:
			reason := view.EndReason
			response.EndReason = &reason
		default:
			return browserSessionResponse{}, false
		}
		return response, true
	}
	if view.EndReason != "" {
		return browserSessionResponse{}, false
	}
	if !canonicalid.Valid(view.UserID) || view.Scope != auth.GeneralSession || view.IdleExpiresAt.IsZero() || view.AbsoluteExpiresAt.IsZero() || view.IdleExpiresAt.After(view.AbsoluteExpiresAt) {
		return browserSessionResponse{}, false
	}
	if len(view.Assignments) == 0 {
		return browserSessionResponse{}, false
	}
	var owner, erasure, limited bool
	assignments := make([]sessionAssignment, 0, len(view.Assignments))
	for _, a := range view.Assignments {
		item := sessionAssignment{ID: a.ID.String(), Limited: a.Limited}
		switch {
		case routes.oidcOnly && a.Role == authz.Custom && a.CustomRoleID.Valid:
			item.CustomRoleID = a.CustomRoleID.UUID.String()
			item.Capabilities = (auth.Principal{Assignments: []auth.Assignment{a}}).NavigationCapabilities()
		case authz.ValidRole(a.Role) && !a.CustomRoleID.Valid:
			if a.Limited && slices.Contains(authz.AdministrativePresets(), a.Role) {
				return browserSessionResponse{}, false
			}
			item.Role = a.Role
			item.Capabilities = authz.Capabilities(a.Role)
			owner = owner || (!a.Limited && authz.IsStructuralOwner(a.Role))
			erasure = erasure || (!a.Limited && authz.CanEraseDeviceData(a.Role))
		default:
			return browserSessionResponse{}, false
		}
		limited = limited || a.Limited
		assignments = append(assignments, item)
	}
	capabilities := assignments[0].Capabilities
	if len(assignments) > 1 {
		capabilities = (auth.Principal{Assignments: view.Assignments}).NavigationCapabilities()
	}
	canApprove := slices.Contains(capabilities, authz.DeviceApprove)
	canReadApple := canApprove || slices.Contains(capabilities, authz.FleetRead) ||
		slices.Contains(capabilities, authz.EndpointSecretsManage) ||
		slices.Contains(capabilities, authz.OperationsRead)
	userID := view.UserID
	var displayName *string
	if view.DisplayName != "" {
		displayName = &view.DisplayName
	}
	role := view.Role
	scope := view.Scope
	idle := view.IdleExpiresAt.UTC().Format(time.RFC3339Nano)
	absolute := view.AbsoluteExpiresAt.UTC().Format(time.RFC3339Nano)
	return browserSessionResponse{
		Assignments: assignments, Authenticated: true, UserID: &userID, DisplayName: displayName, Role: &role, Capabilities: capabilities, Scope: &scope,
		OwnerAuthority:             owner,
		DeviceGroupScoped:          limited && !hasAdministrativeAssignment(assignments),
		AppleMDMDisabled:           routes.appleMDMDisabled && canReadApple,
		LinuxEnrolmentDisabled:     routes.linuxEnrolmentDisabled && canApprove,
		DeviceDataErasureAuthority: routes.oidcOnly && routes.deviceErasureMounted && erasure,
		IdleExpiresAt:              &idle, AbsoluteExpiresAt: &absolute,
	}, true
}

func validRefreshSession(session auth.Session, view auth.BrowserSessionView) bool {
	return view.Authenticated && canonicalid.Valid(session.ID) && session.UserID == view.UserID && session.Scope == auth.GeneralSession &&
		session.IdleExpiresAt.Equal(view.IdleExpiresAt) && session.ExpiresAt.Equal(view.AbsoluteExpiresAt) && session.IdleRemaining > 0
}

func clearBrowserSessionCookies(writer http.ResponseWriter) {
	expired := time.Unix(1, 0).UTC()
	http.SetCookie(writer, &http.Cookie{Name: "__Host-brewmdm-session", Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: expired, MaxAge: -1})
	//nolint:gosec // The CSRF cookie is deliberately readable by the same-origin SPA.
	http.SetCookie(writer, &http.Cookie{Name: "__Host-brewmdm-csrf", Value: "", Path: "/", Secure: true, SameSite: http.SameSiteStrictMode, Expires: expired, MaxAge: -1})
}

func writeBrowserSessionFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, auth.ErrSessionUnavailable) && !auth.SessionOutage(err):
		writeFailure(writer, FailureSet{Authentication: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
