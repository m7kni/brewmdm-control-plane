package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const tapTrustReportPath = "/agent/v1/tap-trust-application-reports"

// tapTrustReportBytes admits the largest report the protocol allows: one row
// for each trusted tap, with a remote of the longest permitted length. The
// allowance covers a row's fixed members and the report's own.
const tapTrustReportBytes = (protocol.TapTrustV1MaximumTaps + 4) * (protocol.TapOperationV1GitRemoteURLUTF8Bytes + 128)

// AgentTapTrustReportService accepts the exact protocol document. It checks the
// bearer again under its own locks before it trusts any identity in the body.
type AgentTapTrustReportService interface {
	AcceptTapTrustReport(context.Context, endpoint.SessionTokenDigest, []byte) (policy.TapTrustReportReceipt, error)
}

type TapTrustReportRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentTapTrustReportService
}

func MountTapTrustReportRoutes(router chi.Router, config TapTrustReportRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("tap trust report route dependencies are required")
	}
	routes := tapTrustReportRoutes{authority: config.Authority, service: config.Service}
	router.Post(tapTrustReportPath, routes.accept)
	return nil
}

type tapTrustReportRoutes struct {
	authority AgentSessionAuthorizer
	service   AgentTapTrustReportService
}

func (routes tapTrustReportRoutes) accept(writer http.ResponseWriter, request *http.Request) {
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
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(tapTrustReportBytes)+1))
	if err != nil || uint64(len(raw)) > tapTrustReportBytes {
		agentSchemaFailure(writer)
		return
	}
	receipt, err := routes.service.AcceptTapTrustReport(request.Context(), endpoint.SessionTokenDigest(digest), raw)
	switch {
	case err == nil && (receipt.Status == "committed" || receipt.Status == "replayed"):
		writeNoStoreJSON(writer, http.StatusOK, map[string]any{"status": receipt.Status, "receivedAt": receipt.ReceivedAt.UTC()})
	case errors.Is(err, policy.ErrTapTrustReportInvalid):
		agentSchemaFailure(writer)
	case errors.Is(err, policy.ErrPolicyUnauthorized):
		agentAuthenticationFailure(writer)
	case errors.Is(err, policy.ErrTapTrustReportConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "tap-trust-report-conflict"})
	default:
		writeFailure(writer, FailureSet{Dependency: policy.ErrPolicyUnavailable})
	}
}

func addTapTrustReportOpenAPI(document map[string]any) {
	paths := document["paths"].(map[string]any)
	securitySchemes, schemas := openAPIComponents(document)
	securitySchemes["DeviceSessionBearer"] = map[string]any{"type": "http", "scheme": "bearer"}
	uuid := map[string]any{"type": "string", "format": "uuid"}
	safeInteger := map[string]any{"type": "integer", "minimum": 1, "maximum": 9007199254740991}
	digest := map[string]any{"type": "string", "pattern": "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$"}
	row := closedOpenAPIObject([]string{"repairKey", "remote"}, map[string]any{"repairKey": digest, "remote": map[string]any{"type": "string", "minLength": 1, "maxLength": protocol.TapOperationV1GitRemoteURLUTF8Bytes}})
	report := closedOpenAPIObject([]string{"schemaId", "protocolVersion", "instanceId", "deviceId", "policyIdentity", "observedAt", "state"}, map[string]any{
		"schemaId": map[string]any{"const": protocol.TapTrustApplicationReportV2SchemaID}, "protocolVersion": map[string]any{"const": protocol.TapTrustApplicationReportV2ProtocolVersion},
		"instanceId": uuid, "deviceId": uuid,
		"policyIdentity": closedOpenAPIObject([]string{"effectiveRevision", "authenticatedEnvelopeDigest"}, map[string]any{"effectiveRevision": safeInteger, "authenticatedEnvelopeDigest": digest}),
		"observedAt":     safeInteger,
		"state":          map[string]any{"enum": []string{protocol.TapTrustApplicationReportV2StateVerified, protocol.TapTrustApplicationReportV2StateUnavailable}},
		"appliedTaps":    map[string]any{"type": "array", "maxItems": protocol.TapTrustV1MaximumTaps, "items": row},
	})
	schemas["TapTrustApplicationReportV2"] = report
	paths[tapTrustReportPath] = map[string]any{"post": map[string]any{
		"summary": "Record the managed taps a Mac trusts under its current policy", "security": []map[string]any{{"DeviceSessionBearer": []string{}}},
		"requestBody": map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": report}}},
		"responses":   map[string]any{"200": map[string]any{"description": "Committed or replayed"}, "400": map[string]any{"description": "Invalid report"}, "401": map[string]any{"description": "Unauthorized"}, "409": map[string]any{"description": "The policy or a newer report has replaced this one"}, "503": map[string]any{"description": "Service unavailable"}},
	}}
}
