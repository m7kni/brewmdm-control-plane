package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/advisory"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type AdvisoryHealthReader interface {
	Read(context.Context) ([]advisory.ProviderHealth, error)
}

type AdvisoryHealthRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reader         AdvisoryHealthReader
	ExpectedOrigin string
}

func MountAdvisoryHealthRoutes(router chi.Router, config *AdvisoryHealthRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Reader == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("advisory health route dependencies are required")
	}
	routes := advisoryHealthRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/advisory/health", agentOperation{authz.FleetRead, routes.read})
	return nil
}

type advisoryHealthRoutes struct {
	config  AdvisoryHealthRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes advisoryHealthRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !validOnboardingRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	if _, ok := routes.browser.authorizeRequest(writer, request); !ok {
		return
	}
	items, err := routes.config.Reader.Read(request.Context())
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	if items == nil {
		items = []advisory.ProviderHealth{}
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": items})
}

func addAdvisoryHealthOpenAPI(document map[string]any, config *AdvisoryHealthRoutesConfig) {
	if config == nil {
		return
	}
	paths := document["paths"].(map[string]any)
	paths["/api/v1/advisory/health"] = map[string]any{"get": map[string]any{
		"summary":    "Read advisory provider health",
		"security":   []map[string]any{{"BrowserSessionCookie": []string{}, "BrowserCSRFCookie": []string{}}},
		"parameters": browserSessionHeaders(false),
		"responses":  map[string]any{"200": map[string]any{"description": "Provider health"}, "400": map[string]any{"description": "Bad Request"}, "401": map[string]any{"description": "Unauthorized"}, "503": map[string]any{"description": "Unavailable"}},
	}}
}
