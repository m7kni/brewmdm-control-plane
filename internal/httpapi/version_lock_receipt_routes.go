package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/versionlock"
	protocolversionlock "github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// AgentVersionLockReceiptService accepts the exact strict protocol envelope;
// the implementation repeats this preliminary bearer check under database
// locks before it treats any identity in the body as authoritative.
type AgentVersionLockReceiptService interface {
	AcceptApplicationReceipt(context.Context, endpoint.SessionTokenDigest, []byte) (versionlock.ReceiptResult, error)
}

type VersionLockReceiptRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentVersionLockReceiptService
}

func MountVersionLockReceiptRoutes(router chi.Router, config VersionLockReceiptRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("version lock receipt route dependencies are required")
	}
	routes := versionLockReceiptRoutes{authority: config.Authority, service: config.Service}
	router.Post("/agent/v1/version-lock/application-receipts", routes.accept)
	return nil
}

type versionLockReceiptRoutes struct {
	authority AgentSessionAuthorizer
	service   AgentVersionLockReceiptService
}

func (routes versionLockReceiptRoutes) accept(writer http.ResponseWriter, request *http.Request) {
	if request == nil || request.Body == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if device, err := routes.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest)); err != nil || !canonicalid.Valid(device) {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(writer)
		} else {
			writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(protocolversionlock.ReceiptIngressBytesV1)+1))
	if err != nil || uint64(len(raw)) > protocolversionlock.ReceiptIngressBytesV1 {
		agentSchemaFailure(writer)
		return
	}
	result, err := routes.service.AcceptApplicationReceipt(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	switch {
	case err == nil && (result.Status == "committed" || result.Status == "replayed"):
		writeNoStoreJSON(writer, http.StatusOK, map[string]any{"status": result.Status, "receivedAt": result.ReceivedAt.UTC()})
	case errors.Is(err, versionlock.ErrInvalidContract):
		agentSchemaFailure(writer)
	case errors.Is(err, versionlock.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, versionlock.ErrNotFound), errors.Is(err, versionlock.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "version-lock-receipt-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: versionlock.ErrUnavailable})
	}
}
