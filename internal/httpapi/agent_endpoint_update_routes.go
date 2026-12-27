package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

// AgentEndpointUpdateResolver resolves an endpoint update from the session
// digest alone. The resolver repeats authority validation while holding its
// transaction-owned locks and derives the device itself.
type AgentEndpointUpdateResolver interface {
	Resolve(context.Context, endpoint.SessionTokenDigest) (update.Resolution, error)
}

type AgentEndpointUpdateReporter interface {
	ReportTerminalOutcome(context.Context, endpoint.SessionTokenDigest, update.TerminalOutcomeReport) error
	ReportRefusal(context.Context, endpoint.SessionTokenDigest, update.RefusalReport) error
}

type AgentEndpointUpdateStager interface {
	ReportStaged(context.Context, endpoint.SessionTokenDigest, update.StageReport) error
}

type AgentEndpointUpdateRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Resolver  AgentEndpointUpdateResolver
	Stager    AgentEndpointUpdateStager
	Reporter  AgentEndpointUpdateReporter
}

func MountAgentEndpointUpdateRoutes(router chi.Router, config AgentEndpointUpdateRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Resolver == nil || config.Stager == nil || config.Reporter == nil {
		return errors.New("complete endpoint update agent route dependencies are required")
	}
	routes := agentEndpointUpdateRoutes{authority: config.Authority, resolver: config.Resolver, stager: config.Stager, reporter: config.Reporter}
	router.Get("/agent/v1/endpoint-update/resolve", routes.resolve)
	router.Post("/agent/v1/endpoint-update/stages", routes.reportStage)
	router.Post("/agent/v1/endpoint-update/outcomes", routes.reportOutcome)
	router.Post("/agent/v1/endpoint-update/refusals", routes.reportRefusal)
	return nil
}

type agentEndpointUpdateRoutes struct {
	authority AgentSessionAuthorizer
	resolver  AgentEndpointUpdateResolver
	stager    AgentEndpointUpdateStager
	reporter  AgentEndpointUpdateReporter
}

func (routes agentEndpointUpdateRoutes) resolve(writer http.ResponseWriter, request *http.Request) {
	if request == nil || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !authorizeEndpointUpdateAgent(writer, request, routes.authority, endpoint.SessionTokenDigest(digest)) {
		return
	}
	if !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	resolution, err := routes.resolver.Resolve(request.Context(), endpoint.SessionTokenDigest(digest))
	if err != nil {
		writeAgentEndpointUpdateFailure(writer, err)
		return
	}
	if resolution.PollAfterSeconds != endpointupdate.EndpointUpdateRolloutV1AssignmentPollIntervalFloorSeconds {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	if len(resolution.RollbackDirective) != 0 {
		if resolution.Assigned || len(resolution.Manifest) != 0 || !validEndpointUpdateRollbackDirective(resolution.RollbackDirective) || !validEndpointUpdateManifest(resolution.RollbackDestinationManifest) {
			writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
			return
		}
		writeNoStoreJSON(writer, http.StatusOK, map[string]any{
			"assignment": nil,
			"rollbackAssignment": map[string]json.RawMessage{
				"destinationManifest": json.RawMessage(resolution.RollbackDestinationManifest),
				"directive":           json.RawMessage(resolution.RollbackDirective),
			},
			"pollAfterSeconds": resolution.PollAfterSeconds,
		})
		return
	}
	if len(resolution.RollbackDestinationManifest) != 0 {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	if !resolution.Assigned {
		writeNoStoreJSON(writer, http.StatusOK, map[string]any{
			"assignment":         nil,
			"rollbackAssignment": nil,
			"pollAfterSeconds":   resolution.PollAfterSeconds,
		})
		return
	}
	if !validEndpointUpdateManifest(resolution.Manifest) {
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{
		"assignment": map[string]json.RawMessage{
			"manifest": json.RawMessage(resolution.Manifest),
		},
		"rollbackAssignment": nil,
		"pollAfterSeconds":   resolution.PollAfterSeconds,
	})
}

func (routes agentEndpointUpdateRoutes) reportOutcome(writer http.ResponseWriter, request *http.Request) {
	if request == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !authorizeEndpointUpdateAgent(writer, request, routes.authority, endpoint.SessionTokenDigest(digest)) {
		return
	}
	maximum := int64(endpointupdate.EndpointUpdateV1OuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(body)) > maximum {
		agentSchemaFailure(writer)
		return
	}
	report, err := endpointupdate.DecodeTerminalOutcomeRequestV1(body)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if err := routes.reporter.ReportTerminalOutcome(request.Context(), endpoint.SessionTokenDigest(digest), update.TerminalOutcomeReport{ManifestID: report.ManifestID, Outcome: update.TerminalOutcome(report.Outcome), Failure: report.Failure}); err != nil {
		writeAgentEndpointUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes agentEndpointUpdateRoutes) reportRefusal(writer http.ResponseWriter, request *http.Request) {
	if request == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !authorizeEndpointUpdateAgent(writer, request, routes.authority, endpoint.SessionTokenDigest(digest)) {
		return
	}
	maximum := int64(endpointupdate.EndpointUpdateV1OuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(body)) > maximum {
		agentSchemaFailure(writer)
		return
	}
	report, err := endpointupdate.DecodeRefusalRequestV1(body)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if err := routes.reporter.ReportRefusal(request.Context(), endpoint.SessionTokenDigest(digest), update.RefusalReport{ManifestID: report.ManifestID, Stage: report.Stage, Cause: report.Cause}); err != nil {
		writeAgentEndpointUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes agentEndpointUpdateRoutes) reportStage(writer http.ResponseWriter, request *http.Request) {
	if request == nil || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || request.URL.ForceQuery || request.URL.RawQuery != "" {
		agentSchemaFailure(writer)
		return
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return
	}
	if !authorizeEndpointUpdateAgent(writer, request, routes.authority, endpoint.SessionTokenDigest(digest)) {
		return
	}
	maximum := int64(endpointupdate.EndpointUpdateV1OuterIngressBytes)
	body, err := io.ReadAll(io.LimitReader(request.Body, maximum+1))
	if err != nil || int64(len(body)) > maximum {
		agentSchemaFailure(writer)
		return
	}
	report, err := endpointupdate.DecodeStageRequestV1(body)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	if err := routes.stager.ReportStaged(request.Context(), endpoint.SessionTokenDigest(digest), update.StageReport{ManifestID: report.ManifestID}); err != nil {
		writeAgentEndpointUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func authorizeEndpointUpdateAgent(writer http.ResponseWriter, request *http.Request, authority AgentSessionAuthorizer, digest endpoint.SessionTokenDigest) bool {
	deviceID, err := authority.Authorize(request.Context(), digest)
	switch {
	case err == nil && canonicalid.Valid(deviceID):
		SetTrustedRequestDevice(request.Context(), deviceID)
		return true
	case errors.Is(err, ErrAgentSessionUnauthorized):
		agentAuthenticationFailure(writer)
	default:
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
	}
	return false
}

func validEndpointUpdateManifest(raw update.SignedManifest) bool {
	_, err := endpointupdate.DecodeManifestV1(raw)
	return err == nil
}

func validEndpointUpdateRollbackDirective(raw update.SignedRollbackDirective) bool {
	_, err := endpointupdate.DecodeRollbackDirectiveV1(raw)
	return err == nil
}

func writeAgentEndpointUpdateFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, update.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, update.ErrInvalidInput):
		agentSchemaFailure(writer)
	case errors.Is(err, update.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, update.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "endpoint-update-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: update.ErrUnavailable})
	}
}
