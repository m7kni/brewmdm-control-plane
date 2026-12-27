package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type AgentCustomAttributeResolver interface {
	Resolve(context.Context, string) ([]byte, error)
}
type AgentCustomAttributeReporter interface {
	Report(context.Context, string, []byte) error
}
type AgentCustomAttributeRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Resolver  AgentCustomAttributeResolver
	Reporter  AgentCustomAttributeReporter
}

func MountAgentCustomAttributeRoutes(router chi.Router, config AgentCustomAttributeRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Resolver == nil || config.Reporter == nil {
		return errors.New("custom attribute agent dependencies are required")
	}
	x := agentCustomAttributeRoutes{authority: config.Authority, resolver: config.Resolver, reporter: config.Reporter}
	router.Get("/api/v1/agent/custom-attributes", x.definitions)
	router.Post("/api/v1/agent/custom-attributes", x.report)
	return nil
}

type agentCustomAttributeRoutes struct {
	authority AgentSessionAuthorizer
	resolver  AgentCustomAttributeResolver
	reporter  AgentCustomAttributeReporter
}

func (x agentCustomAttributeRoutes) device(w http.ResponseWriter, r *http.Request) (string, bool) {
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return "", false
	}
	device, err := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(w)
		return "", false
	}
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return "", false
	}
	if !canonicalid.Valid(device) {
		agentSchemaFailure(w)
		return "", false
	}
	return device, true
}
func (x agentCustomAttributeRoutes) definitions(w http.ResponseWriter, r *http.Request) {
	// Released Macs name a JSON content type on this empty read.
	if r == nil || (headerPresent(r, "Content-Type") && !exactSingletonHeader(r, "Content-Type", "application/json")) || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" || !emptyBody(r) {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.device(w, r)
	if !ok {
		return
	}
	raw, err := x.resolver.Resolve(r.Context(), device)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	if _, err := protocol.DecodeCustomAttributeDefinitionsV1(raw); err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	writeExactJSON(w, raw)
}
func (x agentCustomAttributeRoutes) report(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.device(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(protocol.CustomAttributesV1OuterIngressBytes)))
	if err != nil {
		agentSchemaFailure(w)
		return
	}
	if _, err := protocol.DecodeCustomAttributeValuesV1(raw); err != nil {
		agentSchemaFailure(w)
		return
	}
	if err := x.reporter.Report(r.Context(), device, raw); err != nil {
		if errors.Is(err, customattribute.ErrInvalidInput) {
			agentSchemaFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	// The Mac takes any other answer as a failed report, and then publishes its
	// whole inventory again on every check.
	w.WriteHeader(http.StatusOK)
}
