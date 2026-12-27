package httpapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/upgradesafety"
	protocol "github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

// UpgradeSafetyStatusReporter persists the status chain after the route has
// established the device-session identity. Its composition needs the ordinary
// offer and start-receipt adapters, so this route deliberately does not create
// the service itself.
type UpgradeSafetyStatusReporter interface {
	Report(context.Context, string, []byte) (upgradesafety.ReportResult, error)
}

type UpgradeSafetyRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Reporter  UpgradeSafetyStatusReporter
}

// MountUpgradeSafetyRoutes mounts only endpoint-to-server status ingestion.
// It neither selects policy readers nor emits upgradeSafety in an effective
// policy; those are a separate capability-gated composition concern.
func MountUpgradeSafetyRoutes(router chi.Router, config UpgradeSafetyRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Reporter == nil {
		return errors.New("complete upgrade-safety route dependencies are required")
	}
	routes := upgradeSafetyRoutes{authority: config.Authority, reporter: config.Reporter}
	router.Post("/agent/v1/upgrade-safety/status", routes.report)
	return nil
}

type upgradeSafetyRoutes struct {
	authority AgentSessionAuthorizer
	reporter  UpgradeSafetyStatusReporter
}

func (routes upgradeSafetyRoutes) report(writer http.ResponseWriter, request *http.Request) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	deviceID, err := routes.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return
	}
	if err != nil || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return
	}
	if request.Body == nil || protocol.StatusIngressBytes >= uint64(math.MaxInt64) {
		writeFailure(writer, FailureSet{Dependency: upgradesafety.ErrUnavailable})
		return
	}
	maximum := int64(protocol.StatusIngressBytes)
	raw, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: upgradesafety.ErrUnavailable})
		return
	}
	if int64(len(raw)) > maximum {
		writeNoStoreJSON(writer, http.StatusRequestEntityTooLarge, map[string]string{"error": "request-too-large"})
		return
	}
	result, err := routes.reporter.Report(request.Context(), deviceID, raw)
	if err != nil {
		switch {
		case errors.Is(err, upgradesafety.ErrInvalidInput):
			agentSchemaFailure(writer)
		case errors.Is(err, upgradesafety.ErrUnauthorized):
			agentAuthenticationFailure(writer)
		case errors.Is(err, upgradesafety.ErrConflict):
			writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "upgrade-safety-conflict"})
		case errors.Is(err, upgradesafety.ErrExpired):
			writeNoStoreJSON(writer, http.StatusGone, map[string]string{"error": "upgrade-safety-replay-expired"})
		default:
			writeFailure(writer, FailureSet{Dependency: upgradesafety.ErrUnavailable})
		}
		return
	}
	if !protocol.ValidReceiptV1(result.Receipt) {
		writeFailure(writer, FailureSet{Dependency: upgradesafety.ErrUnavailable})
		return
	}
	status := "committed"
	if result.Replayed {
		status = "replayed"
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"status": status, "receipt": result.Receipt})
}
