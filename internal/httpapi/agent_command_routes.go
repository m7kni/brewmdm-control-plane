package httpapi

import (
	"context"
	"errors"
	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"io"
	"net/http"
)

type AgentCommandReporter interface {
	StoreCommandOutputChunk(context.Context, string, protocol.OperationOutputChunkV1) (protocol.OperationOutputChunkReceiptV1, error)
	ReportCommandResult(context.Context, string, protocol.CommandResultV1) (protocol.CommandResultReceiptV1, error)
	ReportCommandFailure(context.Context, string, protocol.OperationFailureRequestV1) (protocol.OperationFailureReceiptV1, error)
}
type AgentCommandOfferResolver interface {
	NextCommandOffer(context.Context, string) (protocol.CommandOfferV1, error)
}
type AgentCommandRoutesConfig struct {
	Authority    AgentSessionAuthorizer
	Reporter     AgentCommandReporter
	Resolver     AgentCommandOfferResolver
	IngressBytes uint64
}

func MountAgentCommandRoutes(r chi.Router, c AgentCommandRoutesConfig) error {
	if r == nil || c.Authority == nil || c.Reporter == nil || c.Resolver == nil || c.IngressBytes == 0 {
		return errors.New("command agent dependencies are required")
	}
	r.Get("/api/v1/agent/commands", agentCommandRoutes{c}.offer)
	r.Post("/api/v1/agent/commands", agentCommandRoutes{c}.report)
	return nil
}
func (x agentCommandRoutes) device(w http.ResponseWriter, r *http.Request) (string, bool) {
	d, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return "", false
	}
	device, e := x.config.Authority.Authorize(r.Context(), endpoint.SessionTokenDigest(d))
	if errors.Is(e, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(w)
		return "", false
	}
	if e != nil || !canonicalid.Valid(device) {
		writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return "", false
	}
	return device, true
}
func (x agentCommandRoutes) offer(w http.ResponseWriter, r *http.Request) {
	if r == nil || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.RawQuery != "" || !emptyBody(r) {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.device(w, r)
	if !ok {
		return
	}
	value, e := x.config.Resolver.NextCommandOffer(r.Context(), device)
	if e != nil {
		if errors.Is(e, command.ErrNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeFailure(w, FailureSet{Dependency: e})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, value)
}

type agentCommandRoutes struct{ config AgentCommandRoutesConfig }

func (x agentCommandRoutes) report(w http.ResponseWriter, r *http.Request) {
	if r == nil || r.Body == nil || !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		agentSchemaFailure(w)
		return
	}
	device, ok := x.device(w, r)
	if !ok {
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, int64(x.config.IngressBytes)+1)) // #nosec G115 -- protocol ingress bounds are far below MaxInt64.
	if e != nil || uint64(len(raw)) > x.config.IngressBytes {
		agentSchemaFailure(w)
		return
	}
	var v any
	if chunk, err := protocol.DecodeOperationOutputChunkV1(raw); err == nil {
		v, e = x.config.Reporter.StoreCommandOutputChunk(r.Context(), device, chunk)
	} else if result, err := protocol.DecodeCommandResultV1(raw); err == nil {
		v, e = x.config.Reporter.ReportCommandResult(r.Context(), device, result)
	} else if failure, err := protocol.DecodeOperationFailureRequestV1(raw); err == nil {
		v, e = x.config.Reporter.ReportCommandFailure(r.Context(), device, failure)
	} else {
		agentSchemaFailure(w)
		return
	}
	switch {
	case e == nil:
		writeNoStoreJSON(w, http.StatusOK, v)
	case errors.Is(e, command.ErrInvalid), errors.Is(e, command.ErrUnauthorized), errors.Is(e, command.ErrConflict):
		agentSchemaFailure(w)
	default:
		// The report was not judged: the agent keeps it and sends it again.
		writeFailure(w, FailureSet{Dependency: e})
	}
}
