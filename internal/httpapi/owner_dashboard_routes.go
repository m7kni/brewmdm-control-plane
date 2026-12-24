package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/ownerread"
)

type OwnerDashboardReads interface {
	Dashboard(context.Context, auth.Session) (ownerread.Dashboard, error)
}
type OwnerDashboardRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reads          OwnerDashboardReads
	ExpectedOrigin string
	ResponseBytes  uint64
}

// MountOwnerDashboardRoutes is intentionally separate from the integration
// router. The Wave 15 root owns router.go and wires this dependency.
func MountOwnerDashboardRoutes(router chi.Router, config OwnerDashboardRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reads == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete Owner dashboard route dependencies are required")
	}
	routes := ownerDashboardRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/dashboard", agentOperation{authz.FleetRead, routes.dashboard})
	return nil
}

type ownerDashboardRoutes struct {
	config  OwnerDashboardRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes ownerDashboardRoutes) dashboard(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(writer, request) {
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Reads.Dashboard(request.Context(), session)
	if err != nil {
		if errors.Is(err, ownerread.ErrForbidden) {
			writeFailure(writer, FailureSet{Authorization: err})
			return
		}
		writeFailure(writer, FailureSet{Dependency: err})
		return
	}
	encoded, err := json.Marshal(result)
	if result.MDMDeclarations != nil && result.MDMDeclarations.FirstInvalid != nil && (err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes) {
		tile := *result.MDMDeclarations
		tile.FirstInvalid = nil
		result.MDMDeclarations = &tile
		encoded, err = json.Marshal(result)
	}
	if result.DailyHistory != nil && (err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes) {
		result.DailyHistory = nil
		encoded, err = json.Marshal(result)
	}
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: ownerread.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	_, _ = writer.Write(append(encoded, '\n'))
}
func (routes ownerDashboardRoutes) validGET(writer http.ResponseWriter, request *http.Request) bool {
	if request.URL.RawQuery != "" || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	origins := request.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && origins[0] != routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return false
	}
	return true
}
