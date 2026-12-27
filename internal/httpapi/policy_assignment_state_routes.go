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
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/policyassignmentstate"
)

type PolicyAssignmentStateRead interface {
	Read(context.Context, auth.Session, []string) (policyassignmentstate.Response, error)
}

type PolicyAssignmentStateRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Reader         PolicyAssignmentStateRead
	ExpectedOrigin string
	ResponseBytes  uint64
}

func MountPolicyAssignmentStateRoutes(router chi.Router, config PolicyAssignmentStateRoutesConfig) error {
	if router == nil || config.Sessions == nil || config.Reader == nil || !validHTTPSOrigin(config.ExpectedOrigin) || config.ResponseBytes == 0 || config.ResponseBytes >= uint64(math.MaxInt64) {
		return errors.New("complete policy assignment state route dependencies are required")
	}
	routes := policyAssignmentStateRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/policy-assignment-state", agentOperation{authz.FleetRead, routes.read})
	return nil
}

type policyAssignmentStateRoutes struct {
	config  PolicyAssignmentStateRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes policyAssignmentStateRoutes) read(writer http.ResponseWriter, request *http.Request) {
	if !routes.validGET(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	endpointIDs := request.URL.Query()["endpointId"]
	if len(endpointIDs) > policyassignmentstate.MaximumEndpointIDs {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	for _, endpointID := range endpointIDs {
		if !canonicalid.Valid(endpointID) {
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
			return
		}
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	result, err := routes.config.Reader.Read(request.Context(), session, endpointIDs)
	if err != nil {
		switch {
		case errors.Is(err, policyassignmentstate.ErrInvalidInput):
			writeFailure(writer, FailureSet{Schema: err})
		case errors.Is(err, policyassignmentstate.ErrForbidden):
			writeFailure(writer, FailureSet{Authorization: err})
		default:
			writeFailure(writer, FailureSet{Dependency: err})
		}
		return
	}
	encoded, err := json.Marshal(result)
	if err != nil || uint64(len(encoded)+1) > routes.config.ResponseBytes {
		writeFailure(writer, FailureSet{Dependency: policyassignmentstate.ErrUnavailable})
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(append(encoded, '\n'))
}

func (routes policyAssignmentStateRoutes) validGET(request *http.Request) bool {
	if request == nil || request.URL.ForceQuery || !emptyBody(request) || !ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") || !ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		return false
	}
	for key := range request.URL.Query() {
		if key != "endpointId" {
			return false
		}
	}
	origins := request.Header.Values("Origin")
	return len(origins) <= 1 && (len(origins) == 0 || origins[0] == routes.config.ExpectedOrigin)
}
