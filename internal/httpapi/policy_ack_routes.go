package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	ack "github.com/m7kni/brewmdm-protocol/go/policyapplicationacknowledgement"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policyack"
)

const policyDeliveryHeader = "BrewMDM-Policy-Delivery-ID"

type AgentPolicyAcknowledgementService interface {
	AcceptDelivery(context.Context, endpoint.SessionTokenDigest, []byte, *uuid.UUID) (policyack.Result, error)
}
type PolicyAcknowledgementRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentPolicyAcknowledgementService
}

// MountPolicyAcknowledgementRoutes mounts the agent outcome endpoint. At the
// HTTP entry point, ComposeBodyReadDeadline preserves trailers added at EOF
// across request copies made by the router.
func MountPolicyAcknowledgementRoutes(r chi.Router, c PolicyAcknowledgementRoutesConfig) error {
	if r == nil || c.Authority == nil || c.Service == nil {
		return errors.New("policy acknowledgement route dependencies are required")
	}
	x := policyAcknowledgementRoutes{authority: c.Authority, service: c.Service}
	r.Post("/agent/v1/policy/application-acknowledgements", x.accept)
	return nil
}

type policyAcknowledgementRoutes struct {
	authority AgentSessionAuthorizer
	service   AgentPolicyAcknowledgementService
}

func (x policyAcknowledgementRoutes) accept(w http.ResponseWriter, r *http.Request) {
	if !exactSingletonHeader(r, "Content-Type", "application/json") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") || r.URL.ForceQuery || r.URL.RawQuery != "" || r.Body == nil {
		agentSchemaFailure(w)
		return
	}
	deliveryID, valid := parsePolicyDeliveryHeader(r.Header)
	if !valid || hasPolicyDeliveryTrailer(r) {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	if device, err := x.authority.Authorize(r.Context(), endpoint.SessionTokenDigest(digest)); err != nil || !canonicalid.Valid(device) {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(w)
		} else {
			writeFailure(w, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, int64(ack.PolicyApplicationAcknowledgementV1OuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > ack.PolicyApplicationAcknowledgementV1OuterIngressBytes || hasPolicyDeliveryTrailer(r) {
		agentSchemaFailure(w)
		return
	}
	result, err := x.service.AcceptDelivery(r.Context(), endpoint.SessionTokenDigest(digest), raw, deliveryID)
	switch {
	case err == nil && (result.Status == "committed" || result.Status == "replayed"):
		writeNoStoreJSON(w, http.StatusOK, map[string]any{"status": result.Status, "receivedAt": result.ReceivedAt.UTC()})
	case errors.Is(err, policyack.ErrInvalidInput):
		agentSchemaFailure(w)
	case errors.Is(err, policyack.ErrUnauthorized):
		agentAuthenticationFailure(w)
	case errors.Is(err, policyack.ErrUndelivered):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "policy-revision-undelivered"})
	case errors.Is(err, policyack.ErrConflict):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "policy-acknowledgement-conflict"})
	case errors.Is(err, policyack.ErrDeliveryNotCurrent):
		writeNoStoreJSON(w, http.StatusConflict, map[string]string{"error": "policy-delivery-not-current"})
	default:
		writeFailure(w, FailureSet{Dependency: policyack.ErrUnavailable})
	}
}

func parsePolicyDeliveryHeader(header http.Header) (*uuid.UUID, bool) {
	var field []string
	var present bool
	for name, values := range header {
		if !strings.EqualFold(name, policyDeliveryHeader) {
			continue
		}
		if present || len(values) != 1 {
			return nil, false
		}
		field, present = values, true
	}
	if !present {
		return nil, true
	}
	id, err := canonicalid.Read(field[0])
	if err != nil {
		return nil, false
	}
	return &id, true
}

func hasPolicyDeliveryTrailer(r *http.Request) bool {
	// net/http fills Trailer keys from chunked declarations before the body
	// is read, and merges any received trailers at EOF. For a non-chunked
	// request the declaration remains in Header instead.
	for name := range requestTrailers(r) {
		if strings.EqualFold(name, policyDeliveryHeader) {
			return true
		}
	}
	for name, values := range r.Header {
		if strings.EqualFold(name, "Trailer") {
			for _, line := range values {
				for field := range strings.SplitSeq(line, ",") {
					if strings.EqualFold(strings.Trim(field, " \t"), policyDeliveryHeader) {
						return true
					}
				}
			}
		}
	}
	return false
}
