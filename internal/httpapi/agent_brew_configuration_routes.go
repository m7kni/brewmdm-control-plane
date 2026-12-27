package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/brewconfiguration"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// AgentBrewConfigurationResolver supplies the exact protocol document for an
// authenticated endpoint.  The route deliberately does not wrap the document:
// its revision is the acknowledgement key and the endpoint can persist the
// protocol bytes without a lossy server-defined envelope.
type AgentBrewConfigurationResolver interface {
	ResolveBrewConfiguration(context.Context, string) ([]byte, error)
}
type AgentBrewConfigurationReporter interface {
	Acknowledge(context.Context, string, uint64, string) error
	ReportEffective(context.Context, string, brewconfiguration.Document) error
}

type AgentBrewConfigurationRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Resolver  AgentBrewConfigurationResolver
	Reporter  AgentBrewConfigurationReporter
}

func MountAgentBrewConfigurationRoutes(r chi.Router, c AgentBrewConfigurationRoutesConfig) error {
	if r == nil || c.Authority == nil || c.Resolver == nil || c.Reporter == nil {
		return errors.New("brew configuration agent dependencies are required")
	}
	x := agentBrewConfigurationRoutes{authority: c.Authority, resolver: c.Resolver, reporter: c.Reporter}
	r.Get("/agent/v1/brew-configuration/effective", x.effective)
	r.Post("/agent/v1/brew-configuration/acknowledgements", x.acknowledge)
	r.Post("/agent/v1/brew-configuration/effective", x.reportEffective)
	return nil
}

type agentBrewConfigurationRoutes struct {
	authority AgentSessionAuthorizer
	resolver  AgentBrewConfigurationResolver
	reporter  AgentBrewConfigurationReporter
}

func (x agentBrewConfigurationRoutes) device(w http.ResponseWriter, r *http.Request) (string, bool) {
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return "", false
	}
	device, err := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return "", false
	}
	if !canonicalid.Valid(device) {
		agentSchemaFailure(w)
		return "", false
	}
	return device, true
}
func (x agentBrewConfigurationRoutes) acknowledge(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.device(w, r)
	if !ok {
		return
	}
	raw := new(bytes.Buffer)
	if _, err := raw.ReadFrom(http.MaxBytesReader(w, r.Body, 256)); err != nil {
		agentSchemaFailure(w)
		return
	}
	var body struct {
		Revision uint64 `json:"revision"`
		Digest   string `json:"digest"`
	}
	if json.Unmarshal(raw.Bytes(), &body) != nil || len(body.Digest) != sha256.Size*2 {
		agentSchemaFailure(w)
		return
	}
	if _, err := hex.DecodeString(body.Digest); err != nil {
		agentSchemaFailure(w)
		return
	}
	var exact map[string]json.RawMessage
	if json.Unmarshal(raw.Bytes(), &exact) != nil || len(exact) != 2 || exact["revision"] == nil || exact["digest"] == nil {
		agentSchemaFailure(w)
		return
	}
	if err := x.reporter.Acknowledge(r.Context(), device, body.Revision, body.Digest); err != nil {
		if errors.Is(err, brewconfiguration.ErrInvalidInput) {
			agentSchemaFailure(w)
			return
		}
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
func (x agentBrewConfigurationRoutes) reportEffective(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.device(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(protocol.BrewConfigurationV3OuterIngressBytes)))
	if err != nil {
		agentSchemaFailure(w)
		return
	}
	document, err := brewconfiguration.DecodeDocument(raw)
	if err != nil {
		agentSchemaFailure(w)
		return
	}
	if err := x.reporter.ReportEffective(r.Context(), device, document); err != nil {
		if errors.Is(err, brewconfiguration.ErrInvalidInput) {
			agentSchemaFailure(w)
			return
		}
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (x agentBrewConfigurationRoutes) effective(w http.ResponseWriter, r *http.Request) {
	if r == nil || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	device, err := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: err})
		}
		return
	}
	if !canonicalid.Valid(device) || !emptyBody(r) {
		agentSchemaFailure(w)
		return
	}
	raw, err := x.resolver.ResolveBrewConfiguration(r.Context(), device)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	// Revalidate before every delivery so stale/corrupt persisted bytes cannot
	// cross the authenticated endpoint boundary.
	configuration, err := brewconfiguration.DecodeDocument(raw)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	raw, err = brewconfiguration.EncodeDocument(configuration)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: err})
		return
	}
	writeExactJSON(w, raw)
}
