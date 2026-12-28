package httpapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicefacts"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type DeviceFactsService interface {
	Report(context.Context, endpoint.SessionTokenDigest, []byte) (devicefacts.ReportResult, error)
	Current(context.Context, auth.Session, string) (devicefacts.Current, error)
}

type DeviceFactsRoutesConfig struct {
	Authority      AgentSessionAuthorizer
	Sessions       OwnerEnrollmentSessions
	Service        DeviceFactsService
	ExpectedOrigin string
}

func MountDeviceFactsRoutes(router chi.Router, config DeviceFactsRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || protocol.DeviceFactsV5OuterIngressBytes >= uint64(math.MaxInt64) {
		return errors.New("complete device facts route dependencies are required")
	}
	routes := deviceFactsRoutes{config: config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Post("/agent/v1/device-facts", routes.report)
	router.Method(http.MethodGet, "/api/v1/devices/{deviceId}/facts", agentOperation{authz.FleetRead, routes.current})
	return nil
}

type deviceFactsRoutes struct {
	config  DeviceFactsRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes deviceFactsRoutes) report(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	deviceID, err := routes.config.Authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return
	}
	if err != nil || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return
	}
	SetTrustedRequestDevice(request.Context(), deviceID)
	// Only v5 may use the larger envelope. The strict record decoder applies
	// the original limit to earlier revisions before storing a report.
	maximum := int64(protocol.DeviceFactsV5OuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: devicefacts.ErrUnavailable})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	result, err := routes.config.Service.Report(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	if err != nil {
		switch {
		case errors.Is(err, devicefacts.ErrTooLarge):
			writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		case errors.Is(err, devicefacts.ErrInvalidInput):
			agentSchemaFailure(writer)
		case errors.Is(err, devicefacts.ErrCollectedAtInFuture):
			writeNoStoreJSON(writer, http.StatusBadRequest, map[string]string{"error": "collected-at-in-future"})
		case errors.Is(err, devicefacts.ErrUnauthorized):
			agentAuthenticationFailure(writer)
		case errors.Is(err, devicefacts.ErrConflict):
			writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "device-facts-conflict"})
		default:
			writeFailure(writer, FailureSet{Dependency: devicefacts.ErrUnavailable})
		}
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, result)
}

func (routes deviceFactsRoutes) current(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	deviceID := chi.URLParam(request, "deviceId")
	if !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	current, err := routes.config.Service.Current(request.Context(), session, deviceID)
	if err != nil {
		switch {
		case errors.Is(err, devicefacts.ErrUnauthorized):
			writeNoStoreJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
		case errors.Is(err, devicefacts.ErrNotFound):
			writeNoStoreJSON(writer, http.StatusNotFound, map[string]string{"error": "not-found"})
		case errors.Is(err, devicefacts.ErrInvalidInput):
			writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		default:
			writeFailure(writer, FailureSet{Dependency: devicefacts.ErrUnavailable})
		}
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, current)
}
