package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-control-plane/internal/userenrol"
)

// UserEnrolmentService is the enrolment page (#1574). Its authority is the page
// session, never a console session.
type UserEnrolmentService interface {
	Read(ctx context.Context, token string) (userenrol.State, error)
	IssueProfile(ctx context.Context, token string) ([]byte, error)
	IssueAgentSetup(ctx context.Context, token string) ([]byte, error)
	OpenAgentPackage(ctx context.Context, token string) (update.PackageDownload, error)
	SignOut(ctx context.Context, token string) error
}

// UserEnrolmentRoutesConfig supplies the portal and its separate OIDC ceremony.
type UserEnrolmentRoutesConfig struct {
	Service        UserEnrolmentService
	ExpectedOrigin string
	Ceremony       *oidc.EnrolmentHTTP
	// AgentAdministratorDelivery tells admitted users to get agent enrolment from their administrator.
	AgentAdministratorDelivery bool
}

// MountUserEnrolmentRoutes serves the portal without using console sessions.
func MountUserEnrolmentRoutes(router chi.Router, config UserEnrolmentRoutesConfig) error {
	if router == nil || config.Service == nil || config.Ceremony == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("user enrolment routes require a service, sign-in ceremony and canonical HTTPS origin")
	}
	routes := userEnrolmentRoutes{service: config.Service, expectedOrigin: config.ExpectedOrigin, agentAdministratorDelivery: config.AgentAdministratorDelivery}
	router.Get("/api/v1/user-enrolment", routes.read)
	router.Post("/api/v1/user-enrolment/profile", routes.profile)
	router.Post("/api/v1/user-enrolment/agent-setup", routes.agentSetup)
	router.Get("/api/v1/user-enrolment/agent-package", routes.agentPackage)
	router.Post("/api/v1/user-enrolment/sign-out", routes.signOut)
	authority := strings.TrimPrefix(config.ExpectedOrigin, "https://")
	router.Get("/api/v1/user-enrolment/sign-in", enrolmentNavigationHost(authority, config.Ceremony.Start))
	router.Get(oidc.EnrolmentCallbackPath, enrolmentNavigationHost(authority, config.Ceremony.Callback))
	return nil
}

// Callback navigations can arrive cross-site from the provider with no Origin
// header. Check the destination authority, not a caller-supplied forwarded host.
func enrolmentNavigationHost(authority string, next http.HandlerFunc) http.HandlerFunc {
	return func(writer http.ResponseWriter, request *http.Request) {
		if request.Host != authority || request.URL.IsAbs() && (request.URL.Scheme != "https" || request.URL.Host != authority) {
			writer.Header().Set("Referrer-Policy", "no-referrer")
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
		next(writer, request)
	}
}

type userEnrolmentRoutes struct {
	service                    UserEnrolmentService
	expectedOrigin             string
	agentAdministratorDelivery bool
}

type userEnrolmentOffer struct {
	Offered bool `json:"offered"`
	Issued  bool `json:"issued"`
}

type userEnrolmentOrganisation struct {
	DisplayName  string `json:"displayName,omitempty"`
	HelpDeskName string `json:"helpDeskName,omitempty"`
	SupportEmail string `json:"supportEmail,omitempty"`
	SupportPhone string `json:"supportPhone,omitempty"`
	SupportLink  string `json:"supportLink,omitempty"`
}

type userEnrolmentResponse struct {
	SchemaVersion              int                       `json:"schemaVersion"`
	Open                       bool                      `json:"open"`
	Organisation               userEnrolmentOrganisation `json:"organisation"`
	SignedIn                   bool                      `json:"signedIn"`
	ExpiresAt                  *time.Time                `json:"expiresAt"`
	Profile                    userEnrolmentOffer        `json:"profile"`
	ProfileEnrolled            bool                      `json:"profileEnrolled,omitempty"`
	ProfileExpired             bool                      `json:"profileExpired,omitempty"`
	Agent                      userEnrolmentOffer        `json:"agent"`
	AgentVersion               *string                   `json:"agentVersion"`
	AgentAdministratorDelivery bool                      `json:"agentAdministratorDelivery,omitempty"`
}

func userEnrolmentToken(request *http.Request) string {
	value := ""
	found := false
	for _, cookie := range request.Cookies() {
		if cookie.Name != oidc.EnrolmentSessionCookie {
			continue
		}
		if found {
			return ""
		}
		value, found = cookie.Value, true
	}
	return value
}

func (routes userEnrolmentRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !validBrowserSessionGET(request, routes.expectedOrigin) || request.URL.RawQuery != "" || request.URL.ForceQuery {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	state, err := routes.service.Read(request.Context(), userEnrolmentToken(request))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	response := userEnrolmentResponse{
		SchemaVersion: 1, Open: state.Open, SignedIn: state.SignedIn,
	}
	if state.SignedIn {
		response.Organisation = userEnrolmentOrganisation(state.Organisation)
		response.Profile, response.Agent = userEnrolmentOffer(state.Profile), userEnrolmentOffer(state.Agent)
		response.ProfileEnrolled, response.ProfileExpired = state.ProfileEnrolled, state.ProfileExpired
		response.AgentAdministratorDelivery = routes.agentAdministratorDelivery
		expires := state.ExpiresAt.UTC()
		response.ExpiresAt = &expires
	}
	if state.SignedIn && state.Agent.Offered {
		response.AgentVersion = &state.AgentVersion
	}
	writeNoStoreJSON(writer, http.StatusOK, response)
}

// validMutation admits only a body-less request the page itself made: the
// session cookie is SameSite=Lax, and this is what keeps another site from
// spending it.
func (routes userEnrolmentRoutes) validMutation(request *http.Request) bool {
	if request.ContentLength > 0 || len(request.TransferEncoding) != 0 || request.URL.RawQuery != "" || request.URL.ForceQuery ||
		len(request.Header.Values("Content-Encoding")) != 0 || len(request.Header.Values("Authorization")) != 0 ||
		!exactSingletonHeader(request, "Origin", routes.expectedOrigin) ||
		!exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") || !exactSingletonHeader(request, "Sec-Fetch-Mode", "cors") {
		return false
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, 1))
	return err == nil && len(body) == 0
}

func (routes userEnrolmentRoutes) profile(writer http.ResponseWriter, request *http.Request) {
	routes.issue(writer, request, routes.service.IssueProfile, "application/x-apple-aspen-config", "BrewMDM-Enrolment.mobileconfig")
}

func (routes userEnrolmentRoutes) agentSetup(writer http.ResponseWriter, request *http.Request) {
	routes.issue(writer, request, routes.service.IssueAgentSetup, "text/x-shellscript", userenrol.AgentSetupName)
}

func (routes userEnrolmentRoutes) issue(writer http.ResponseWriter, request *http.Request, issue func(context.Context, string) ([]byte, error), contentType, name string) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	issued, err := issue(request.Context(), userEnrolmentToken(request))
	defer clear(issued)
	if err != nil {
		writeUserEnrolmentFailure(writer, err)
		return
	}
	userEnrolmentAttachment(writer, contentType, name, int64(len(issued)))
	_, _ = writer.Write(issued)
}

// agentPackage is a link on the page: a same-origin navigation that streams a
// download. It changes nothing, so it needs no origin.
func (routes userEnrolmentRoutes) agentPackage(writer http.ResponseWriter, request *http.Request) {
	if request.ContentLength > 0 || len(request.TransferEncoding) != 0 || request.URL.RawQuery != "" || request.URL.ForceQuery ||
		!exactSingletonHeader(request, "Sec-Fetch-Site", "same-origin") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	download, err := routes.service.OpenAgentPackage(request.Context(), userEnrolmentToken(request))
	if err != nil {
		writeUserEnrolmentFailure(writer, err)
		return
	}
	defer func() { _ = download.Body.Close() }()
	userEnrolmentAttachment(writer, "application/octet-stream", userenrol.AgentPackageName, download.Size)
	_, _ = io.CopyN(writer, download.Body, download.Size)
}

func userEnrolmentAttachment(writer http.ResponseWriter, contentType, name string, size int64) {
	header := writer.Header()
	header.Set("Cache-Control", "no-store")
	header.Set("X-Content-Type-Options", "nosniff")
	header.Set("Content-Type", contentType)
	header.Set("Content-Disposition", `attachment; filename="`+strings.ReplaceAll(name, `"`, "")+`"`)
	header.Set("Content-Length", strconv.FormatInt(size, 10))
	writer.WriteHeader(http.StatusOK)
}

func (routes userEnrolmentRoutes) signOut(writer http.ResponseWriter, request *http.Request) {
	if !routes.validMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if err := routes.service.SignOut(request.Context(), userEnrolmentToken(request)); err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	http.SetCookie(writer, &http.Cookie{Name: oidc.EnrolmentSessionCookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()})
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func writeUserEnrolmentFailure(writer http.ResponseWriter, err error) {
	status, code := http.StatusServiceUnavailable, "unavailable"
	switch {
	case errors.Is(err, userenrol.ErrSignedOut):
		status, code = http.StatusUnauthorized, "authentication-unavailable"
	case errors.Is(err, userenrol.ErrRefused):
		status, code = http.StatusForbidden, "forbidden"
	case errors.Is(err, userenrol.ErrNotOffered):
		status, code = http.StatusNotFound, "not-found"
	case errors.Is(err, userenrol.ErrAlreadyIssued):
		status, code = http.StatusConflict, "conflict"
	}
	writeNoStoreJSON(writer, status, map[string]string{"error": code})
}
