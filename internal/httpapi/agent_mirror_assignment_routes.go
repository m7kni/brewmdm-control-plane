package httpapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mirrorassignment"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

type AgentMirrorAssignmentService interface {
	Resolve(context.Context, []byte) ([]byte, error)
	ReportReceipt(context.Context, []byte, []byte) error
	ReportEffective(context.Context, []byte, []byte) error
}

type AgentMirrorAssignmentRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentMirrorAssignmentService
}

func MountAgentMirrorAssignmentRoutes(router chi.Router, config AgentMirrorAssignmentRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("mirror assignment agent dependencies are required")
	}
	routes := agentMirrorAssignmentRoutes{authority: config.Authority, service: config.Service}
	router.Get("/agent/v1/homebrew-mirror-assignment/effective", routes.resolve)
	router.Post("/agent/v1/homebrew-mirror-assignment/receipts", routes.receipt)
	router.Post("/agent/v1/homebrew-mirror-assignment/effective", routes.effective)
	return nil
}

type agentMirrorAssignmentRoutes struct {
	authority AgentSessionAuthorizer
	service   AgentMirrorAssignmentService
}

func (routes agentMirrorAssignmentRoutes) token(writer http.ResponseWriter, request *http.Request) ([]byte, bool) {
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return nil, false
	}
	if _, err := routes.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest)); err != nil {
		if errors.Is(err, ErrAgentSessionUnauthorized) {
			agentAuthenticationFailure(writer)
		} else {
			writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		}
		return nil, false
	}
	return digest, true
}

func (routes agentMirrorAssignmentRoutes) resolve(writer http.ResponseWriter, request *http.Request) {
	if request == nil || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" || !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	token, ok := routes.token(writer, request)
	if !ok {
		return
	}
	raw, err := routes.service.Resolve(request.Context(), token)
	if errors.Is(err, mirrorassignment.ErrNoCurrentAssignment) {
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	if err != nil {
		writeMirrorAssignmentAgentFailure(writer, err)
		return
	}
	assignment, err := protocol.DecodeHomebrewMirrorAssignmentV1(raw)
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: mirrorassignment.ErrUnavailable})
		return
	}
	digest := protocol.AssignmentDigestV1(raw)
	writer.Header().Set("Cache-Control", "no-store, no-transform")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("ETag", `"`+digest+`"`)
	writer.Header().Set("Content-Location", "/agent/v1/homebrew-mirror-assignment/revisions/"+assignment.AssignmentID+"/"+strconv.FormatUint(assignment.AssignmentRevision, 10))
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(raw) // #nosec G705 -- strict protocol bytes are delivered without transformation.
}

func (routes agentMirrorAssignmentRoutes) receipt(writer http.ResponseWriter, request *http.Request) {
	routes.report(writer, request, protocol.HomebrewMirrorAssignmentV1ReportIngressBytes, func(token, raw []byte) error {
		if _, err := protocol.DecodeHomebrewMirrorAssignmentReceiptV1(raw); err != nil {
			return mirrorassignment.ErrInvalidInput
		}
		return routes.service.ReportReceipt(request.Context(), token, raw)
	})
}

func (routes agentMirrorAssignmentRoutes) effective(writer http.ResponseWriter, request *http.Request) {
	routes.report(writer, request, protocol.HomebrewMirrorAssignmentV1ReportIngressBytes, func(token, raw []byte) error {
		if _, err := protocol.DecodeHomebrewMirrorEffectiveReportV1(raw); err != nil {
			return mirrorassignment.ErrInvalidInput
		}
		return routes.service.ReportEffective(request.Context(), token, raw)
	})
}

func (routes agentMirrorAssignmentRoutes) report(writer http.ResponseWriter, request *http.Request, maximum uint64, apply func([]byte, []byte) error) {
	if request == nil || request.Body == nil || maximum > math.MaxInt64 || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	token, ok := routes.token(writer, request)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(maximum)))
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if err := apply(token, raw); err != nil {
		writeMirrorAssignmentAgentFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func writeMirrorAssignmentAgentFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, mirrorassignment.ErrInvalidInput):
		agentSchemaFailure(writer)
	case errors.Is(err, mirrorassignment.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, mirrorassignment.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "mirror-assignment-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: mirrorassignment.ErrUnavailable})
	}
}
