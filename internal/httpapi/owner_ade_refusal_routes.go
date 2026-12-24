package httpapi

import (
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/aderefusal"
)

// OwnerADEMinimumRefusalRoutesConfig supplies the browser boundary and the
// existing Owner API response budget for the refusal read.
type OwnerADEMinimumRefusalRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        *aderefusal.ReadService
	ExpectedOrigin string
	ResponseBytes  uint64
}

// MountOwnerADEMinimumRefusalRoutes registers only the refusal GET, for the
// browser session and an admitted agent grant. It does not mount ADE onboarding.
func MountOwnerADEMinimumRefusalRoutes(router chi.Router, config OwnerADEMinimumRefusalRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 {
		return errors.New("complete ADE minimum-OS refusal read dependencies are required")
	}
	browser := ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}
	get := mdmDeviceRoutes{config: MDMDeviceRoutesConfig{ExpectedOrigin: config.ExpectedOrigin, ResponseBytes: config.ResponseBytes}}
	router.Method(http.MethodGet, "/api/v1/mdm/ade/minimum-os-refusals", agentOperation{authz.FleetRead, func(w http.ResponseWriter, req *http.Request) {
		if !get.validGET(req) || headerPresent(req, "Authorization") {
			writeFailure(w, FailureSet{Schema: errInvalidRequest})
			return
		}
		// Match ADE browser ingress without sliding the session's idle expiry.
		req = req.WithContext(auth.WithoutSessionRenewal(req.Context()))
		session, ok := browser.authorizeRequest(w, req)
		if !ok {
			return
		}
		out, err := config.Service.List(req.Context(), session)
		switch {
		case errors.Is(err, aderefusal.ErrForbidden):
			writeFailure(w, FailureSet{Authorization: err})
		case err != nil:
			writeFailure(w, FailureSet{Dependency: aderefusal.ErrUnavailable})
		default:
			get.writeJSON(w, out)
		}
	}})
	return nil
}
