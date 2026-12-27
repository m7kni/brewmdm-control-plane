package httpapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/dependencyedge"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type DependencyEdgeReporter interface {
	Report(context.Context, string, []byte) (dependencyedge.ReportResult, error)
}
type DependencyEdgeRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Reporter  DependencyEdgeReporter
}

func MountDependencyEdgeRoutes(router chi.Router, config DependencyEdgeRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Reporter == nil || protocol.HomebrewDependencyEdgesV1OuterIngressBytes >= uint64(math.MaxInt64) {
		return errors.New("complete dependency edge route dependencies are required")
	}
	router.Post("/api/v1/agent/dependency-edges", dependencyEdgeRoutes{config}.report)
	return nil
}

type dependencyEdgeRoutes struct{ config DependencyEdgeRoutesConfig }

func (r dependencyEdgeRoutes) report(w http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	device, err := r.config.Authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(w)
		return
	}
	if err != nil || !canonicalid.Valid(device) {
		writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return
	}
	maximum := int64(protocol.HomebrewDependencyEdgesV1OuterIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(w, FailureSet{Dependency: dependencyedge.ErrUnavailable})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	result, err := r.config.Reporter.Report(request.Context(), device, raw)
	if err != nil {
		if errors.Is(err, dependencyedge.ErrInvalidInput) {
			agentSchemaFailure(w)
			return
		}
		if errors.Is(err, dependencyedge.ErrUnauthorized) {
			agentAuthenticationFailure(w)
			return
		}
		writeFailure(w, FailureSet{Dependency: dependencyedge.ErrUnavailable})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, result)
}
