package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesurfacestatus"
	contract "github.com/m7kni/brewmdm-protocol/go/runtimesurfacestatus"
)

type RuntimeSurfaceStatusHTTPService interface {
	Report(context.Context, endpoint.SessionTokenDigest, []byte) (runtimesurfacestatus.Result, error)
}
type RuntimeSurfaceStatusRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   RuntimeSurfaceStatusHTTPService
}

func MountRuntimeSurfaceStatusRoutes(router chi.Router, config RuntimeSurfaceStatusRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("complete runtime surface status route dependencies are required")
	}
	routes := runtimeSurfaceStatusRoutes{authority: config.Authority, service: config.Service}
	router.Post("/agent/v1/runtime-surface-status", routes.report)
	return nil
}

type runtimeSurfaceStatusRoutes struct {
	authority AgentSessionAuthorizer
	service   RuntimeSurfaceStatusHTTPService
}

func (r runtimeSurfaceStatusRoutes) report(w http.ResponseWriter, request *http.Request) {
	if request == nil || request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	deviceID, err := r.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(w)
		return
	}
	if err != nil || !canonicalid.Valid(deviceID) {
		writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return
	}
	SetTrustedRequestDevice(request.Context(), deviceID)
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(contract.RuntimeSurfaceStatusMaximumDocumentBytesV1)+1))
	if err != nil {
		writeFailure(w, FailureSet{Dependency: runtimesurfacestatus.ErrUnavailable})
		return
	}
	if uint64(len(raw)) > contract.RuntimeSurfaceStatusMaximumDocumentBytesV1 {
		writeNoStoreJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	result, err := r.service.Report(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	if err != nil {
		switch {
		case errors.Is(err, runtimesurfacestatus.ErrInvalidInput):
			agentSchemaFailure(w)
		case errors.Is(err, runtimesurfacestatus.ErrUnauthorized):
			agentAuthenticationFailure(w)
		case errors.Is(err, runtimesurfacestatus.ErrConflict):
			writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "runtime-surface-status-conflict"})
		default:
			writeFailure(w, FailureSet{Dependency: runtimesurfacestatus.ErrUnavailable})
		}
		return
	}
	if result.Status != "committed" && result.Status != "replayed" && result.Status != "ignored" {
		writeFailure(w, FailureSet{Dependency: runtimesurfacestatus.ErrUnavailable})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"status": result.Status, "runtimeSurfaceStatus": map[string]any{"state": result.Current.State, "reportedAt": result.Current.ReportedAt, "updatedAt": result.Current.UpdatedAt}})
}
