package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/onboarding"
)

type OnboardingService interface {
	Read(context.Context, auth.Session) (onboarding.View, error)
	Dismiss(context.Context, auth.Session) error
}

type OnboardingRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        OnboardingService
	ExpectedOrigin string
}

func MountOnboardingRoutes(router chi.Router, config *OnboardingRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("onboarding route dependencies are required")
	}
	routes := onboardingRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/onboarding", agentOperation{authz.FleetRead, routes.read})
	router.Method(http.MethodPost, "/api/v1/onboarding/dismiss", agentOperation{onboarding.DismissCapability, routes.dismiss})
	return nil
}

type onboardingRoutes struct {
	config  OnboardingRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes onboardingRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !validOnboardingRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Service.Read(request.Context(), session)
	if errors.Is(err, onboarding.ErrForbidden) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	}
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes onboardingRoutes) dismiss(writer http.ResponseWriter, request *http.Request) {
	if !validOnboardingRead(request) || !emptyBody(request) || !ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Service.Dismiss(request.Context(), session); errors.Is(err, onboarding.ErrForbidden) {
		writeFailure(writer, FailureSet{Authorization: err})
		return
	} else if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func validOnboardingRead(request *http.Request) bool {
	return request != nil && request.URL.RawQuery == "" && !headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func addOnboardingOpenAPI(document map[string]any, config *OnboardingRoutesConfig) {
	if config == nil {
		return
	}
	paths := document["paths"].(map[string]any)
	security := []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}}
	paths["/api/v1/onboarding"] = map[string]any{"get": map[string]any{
		"summary": "Read the owner onboarding checklist", "security": security, "parameters": browserSessionHeaders(false),
		"responses": map[string]any{"200": map[string]any{"description": "Current checklist"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"}},
	}}
	paths["/api/v1/onboarding/dismiss"] = map[string]any{"post": map[string]any{
		"summary": "Dismiss the owner onboarding checklist", "security": security, "parameters": browserSessionHeaders(true),
		"responses": map[string]any{"204": map[string]any{"description": "Dismissed"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "403": map[string]any{"description": "Forbidden"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
