package httpapi

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	contract "github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
)

type AgentEndpointLogStreamService interface {
	Accept(context.Context, []byte, []byte) (endpointlogstream.Receipt, bool, error)
	Resolve(context.Context, string) (endpointlogstream.Configuration, error)
}
type AgentEndpointLogStreamRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentEndpointLogStreamService
}

func MountAgentEndpointLogStreamRoutes(r chi.Router, c AgentEndpointLogStreamRoutesConfig) error {
	if r == nil || c.Authority == nil || c.Service == nil {
		return errors.New("endpoint log stream agent dependencies are required")
	}
	x := agentEndpointLogStreamRoutes{c.Authority, c.Service}
	r.Get("/agent/v1/endpoint-log-stream/configuration", x.configuration)
	r.Post("/agent/v1/endpoint-log-stream/batches", x.accept)
	return nil
}

type agentEndpointLogStreamRoutes struct {
	authority AgentSessionAuthorizer
	service   AgentEndpointLogStreamService
}

func (x agentEndpointLogStreamRoutes) configuration(w http.ResponseWriter, r *http.Request) {
	if r == nil || headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" || !emptyBody(r) {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	deviceID, err := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	if !canonicalid.Valid(deviceID) {
		writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return
	}
	configuration, err := x.service.Resolve(r.Context(), deviceID)
	if err != nil {
		writeFailure(w, FailureSet{Dependency: endpointlogstream.ErrUnavailable})
		return
	}
	issuedAt, expiresAt := configuration.IssuedAt.Unix(), configuration.ExpiresAt.Unix()
	if configuration.DeviceID != deviceID || issuedAt < 0 || expiresAt <= issuedAt {
		writeFailure(w, FailureSet{Dependency: endpointlogstream.ErrUnavailable})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, contract.ConfigurationV1{
		SchemaID: contract.ConfigurationSchemaIDV1, ProtocolVersion: contract.EndpointLogStreamV1FormatVersion,
		State: contract.StreamStateV1(configuration.State), RetentionClass: contract.RetentionClassV1(configuration.RetentionClass),
		IssuedAt: uint64(issuedAt), ExpiresAt: uint64(expiresAt), // #nosec G115 -- explicit non-negative checks above.
	})
}

func (x agentEndpointLogStreamRoutes) accept(w http.ResponseWriter, r *http.Request) {
	if !exactSingletonHeader(r, "Content-Type", "application/json") || !exactSingletonHeader(r, "Content-Encoding", "gzip") || headerPresent(r, "Idempotency-Key") {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	if _, e := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(digest)); e != nil {
		if errors.Is(e, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	if r.Body == nil || contract.EndpointLogStreamV1OuterIngressBytes >= uint64(math.MaxInt64) {
		writeFailure(w, FailureSet{Dependency: endpointlogstream.ErrUnavailable})
		return
	}
	compressed, e := io.ReadAll(io.LimitReader(r.Body, int64(contract.EndpointLogStreamV1OuterIngressBytes)+1))
	if e != nil || uint64(len(compressed)) > contract.EndpointLogStreamV1OuterIngressBytes {
		agentSchemaFailure(w)
		return
	}
	raw, ok := strictGzip(compressed)
	if !ok {
		agentSchemaFailure(w)
		return
	}
	receipt, replayed, e := x.service.Accept(r.Context(), digest, raw)
	if e != nil {
		if errors.Is(e, endpointlogstream.ErrAuthority) {
			agentAuthenticationFailure(w)
		} else if errors.Is(e, endpointlogstream.ErrInvalid) || errors.Is(e, endpointlogstream.ErrRefused) {
			agentSchemaFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: endpointlogstream.ErrUnavailable})
		}
		return
	}
	if receipt.BatchID == "" || receipt.StreamReceiptID == "" || receipt.FirstSequence == "" || receipt.LastSequence == "" || receipt.ReceivedAt.IsZero() {
		writeFailure(w, FailureSet{Dependency: endpointlogstream.ErrUnavailable})
		return
	}
	disposition := receipt.Disposition
	if replayed {
		disposition = "replayed"
	}
	if disposition != "accepted" && disposition != "replayed" && disposition != "refused" {
		writeFailure(w, FailureSet{Dependency: endpointlogstream.ErrUnavailable})
		return
	}
	writeNoStoreJSON(w, http.StatusOK, map[string]any{"schemaId": contract.ReceiptSchemaIDV1, "protocolVersion": contract.EndpointLogStreamV1FormatVersion, "batchId": receipt.BatchID, "firstSequence": receipt.FirstSequence, "lastSequence": receipt.LastSequence, "receivedAt": receipt.ReceivedAt.UTC().Unix(), "streamReceiptId": receipt.StreamReceiptID, "disposition": disposition})
}

func strictGzip(compressed []byte) ([]byte, bool) {
	reader := bytes.NewReader(compressed)
	gzipReader, err := gzip.NewReader(reader)
	if err != nil {
		return nil, false
	}
	gzipReader.Multistream(false)
	raw, err := io.ReadAll(io.LimitReader(gzipReader, int64(contract.EndpointLogStreamV1OuterIngressBytes)+1))
	if closeErr := gzipReader.Close(); err != nil || closeErr != nil || uint64(len(raw)) > contract.EndpointLogStreamV1OuterIngressBytes || reader.Len() != 0 {
		return nil, false
	}
	return raw, true
}
