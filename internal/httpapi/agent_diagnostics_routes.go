package httpapi

import (
	"context"
	"errors"
	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/diagnostics"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-protocol/go/agentdiagnostics"
	"net/http"
	"time"
)

type AgentDiagnosticsResolver interface {
	Resolve(context.Context, string) (diagnostics.Configuration, error)
}
type AgentDiagnosticsRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Resolver  AgentDiagnosticsResolver
}

func MountAgentDiagnosticsRoutes(r chi.Router, c AgentDiagnosticsRoutesConfig) error {
	if r == nil || c.Authority == nil || c.Resolver == nil {
		return errors.New("diagnostics agent dependencies are required")
	}
	x := agentDiagnosticsRoutes{c.Authority, c.Resolver}
	r.Get("/agent/v1/diagnostics/configuration", x.configuration)
	return nil
}

type agentDiagnosticsRoutes struct {
	authority AgentSessionAuthorizer
	resolver  AgentDiagnosticsResolver
}

func (x agentDiagnosticsRoutes) configuration(w http.ResponseWriter, r *http.Request) {
	if r == nil || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	d, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	device, e := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(d))
	if e != nil {
		if errors.Is(e, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	if !canonicalid.Valid(device) || !emptyBody(r) {
		agentSchemaFailure(w)
		return
	}
	v, e := x.resolver.Resolve(r.Context(), device)
	if e != nil {
		writeFailure(w, FailureSet{Dependency: diagnostics.ErrUnavailable})
		return
	}
	issuedAt, expiresAt := v.IssuedAt.Unix(), v.ExpiresAt.Unix()
	if issuedAt < 0 || expiresAt < 0 {
		writeFailure(w, FailureSet{Dependency: diagnostics.ErrUnavailable})
		return
	}
	raw, e := agentdiagnostics.EncodeConfigurationV1(agentdiagnostics.ConfigurationV1{
		SchemaID: agentdiagnostics.ConfigurationSchemaIDV1, ProtocolVersion: agentdiagnostics.ConfigurationProtocolVersionV1,
		Levels:   agentdiagnostics.LevelsV1{Daemon: v.Levels.Daemon, Containment: v.Levels.Containment, RootHelper: v.Levels.RootHelper},
		IssuedAt: uint64(issuedAt), ExpiresAt: uint64(expiresAt), // #nosec G115 -- non-negative values checked immediately above.
	})
	if e != nil {
		writeFailure(w, FailureSet{Dependency: diagnostics.ErrUnavailable})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(raw, '\n'))
}

var _ = time.Second
