package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	controlsecret "github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/targetplatform"
	protocolsecret "github.com/m7kni/brewmdm-protocol/go/endpointsecret"
)

type EndpointSecretOwnerService interface {
	Set(context.Context, auth.Session, controlsecret.SetInput) (controlsecret.View, error)
	Rotate(context.Context, auth.Session, string, string) (controlsecret.View, error)
	Delete(context.Context, auth.Session, string) error
	List(context.Context, auth.Session) ([]controlsecret.View, error)
	Detail(context.Context, auth.Session, string) (controlsecret.View, error)
}

type EndpointSecretAgentService interface {
	Deliver(context.Context, string, controlsecret.DeliveryCorrelation) (*protocolsecret.DeliveryV1, error)
	AcceptReceipt(context.Context, string, protocolsecret.ReceiptV1) (protocolsecret.ReceiptV1, error)
}

type EndpointSecretRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Owner          EndpointSecretOwnerService
	Agent          EndpointSecretAgentService
	AgentAuthority AgentSessionAuthorizer
	ExpectedOrigin string
}

func MountEndpointSecretRoutes(router chi.Router, config *EndpointSecretRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Sessions == nil || config.Owner == nil || config.Agent == nil || config.AgentAuthority == nil || !validHTTPSOrigin(config.ExpectedOrigin) {
		return errors.New("endpoint secret route dependencies are required")
	}
	routes := endpointSecretRoutes{config: *config, browser: ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin}}
	router.Method(http.MethodGet, "/api/v1/endpoint-secrets", deviceSecretsOperation(authz.EndpointSecretsManage, routes.list))
	router.Method(http.MethodGet, "/api/v1/endpoint-secrets/{secretId}", deviceSecretsOperation(authz.EndpointSecretsManage, routes.detail))
	router.Method(http.MethodPost, "/api/v1/endpoint-secrets", deviceSecretsOperation(authz.EndpointSecretsManage, routes.set))
	router.Method(http.MethodPost, "/api/v1/endpoint-secrets/{secretId}/rotate", deviceSecretsOperation(authz.EndpointSecretsManage, routes.rotate))
	router.Method(http.MethodDelete, "/api/v1/endpoint-secrets/{secretId}", deviceSecretsOperation(authz.EndpointSecretsManage, routes.delete))
	router.Get("/api/v1/agent/endpoint-secrets", routes.deliver)
	router.Post("/api/v1/agent/endpoint-secrets", routes.receipt)
	return nil
}

type endpointSecretRoutes struct {
	config  EndpointSecretRoutesConfig
	browser ownerEnrollmentRoutes
}

func (routes endpointSecretRoutes) list(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	items, err := routes.config.Owner.List(request.Context(), session)
	if err != nil {
		routes.ownerFailure(writer, err)
		return
	}
	if items == nil {
		items = []controlsecret.View{}
	}
	writeNoStoreJSON(writer, http.StatusOK, map[string]any{"items": items})
}

func (routes endpointSecretRoutes) detail(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerRead(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Owner.Detail(request.Context(), session, chi.URLParam(request, "secretId"))
	if err != nil {
		routes.ownerFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes endpointSecretRoutes) set(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(protocolsecret.EndpointSecretV1OuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > protocolsecret.EndpointSecretV1OuterIngressBytes {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	var input controlsecret.SetInput
	if !decodeExact(raw, &input, "displayName", "environmentVariableName", "value", "targets") || !exactNested(raw, "targets", "endpointIds", "groupIds") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Owner.Set(request.Context(), session, input)
	if err != nil {
		routes.ownerFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusCreated, view)
}

func (routes endpointSecretRoutes) rotate(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerMutation(request) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(protocolsecret.EndpointSecretV1WrappedValueUtf8BytesMaximum)+32))
	var body struct {
		Value string `json:"value"`
	}
	if err != nil || !decodeExact(raw, &body, "value") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	view, err := routes.config.Owner.Rotate(request.Context(), session, chi.URLParam(request, "secretId"), body.Value)
	if err != nil {
		routes.ownerFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, view)
}

func (routes endpointSecretRoutes) delete(writer http.ResponseWriter, request *http.Request) {
	if !routes.validOwnerRead(request) || !emptyBody(request) || !ownerTransportHeader(request, "Origin", routes.config.ExpectedOrigin) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	if !ok {
		return
	}
	if err := routes.config.Owner.Delete(request.Context(), session, chi.URLParam(request, "secretId")); err != nil {
		routes.ownerFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes endpointSecretRoutes) deliver(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	if request.Body != nil && !emptyBody(request) || headerPresent(request, "Content-Type") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") || len(query) != 3 || len(query["operationId"]) != 1 || len(query["deliveryAttemptId"]) != 1 || len(query["offerDigest"]) != 1 {
		agentSchemaFailure(writer)
		return
	}
	deviceID, ok := routes.agentDevice(writer, request)
	if !ok {
		return
	}
	delivery, err := routes.config.Agent.Deliver(request.Context(), deviceID, controlsecret.DeliveryCorrelation{OperationID: query.Get("operationId"), DeliveryAttemptID: query.Get("deliveryAttemptId"), OfferDigest: query.Get("offerDigest")})
	if err != nil {
		routes.agentFailure(writer, err)
		return
	}
	if delivery == nil {
		writer.Header().Set("Cache-Control", "no-store")
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, delivery)
}

func (routes endpointSecretRoutes) receipt(writer http.ResponseWriter, request *http.Request) {
	if request.Body == nil || request.URL.RawQuery != "" || !exactSingletonHeader(request, "Content-Type", "application/json") || headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(protocolsecret.EndpointSecretV1OuterIngressBytes)+1))
	if err != nil || uint64(len(raw)) > protocolsecret.EndpointSecretV1OuterIngressBytes {
		agentSchemaFailure(writer)
		return
	}
	receipt, err := protocolsecret.DecodeReceiptV1(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	deviceID, ok := routes.agentDevice(writer, request)
	if !ok {
		return
	}
	stored, err := routes.config.Agent.AcceptReceipt(request.Context(), deviceID, receipt)
	if err != nil {
		routes.agentFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, stored)
}

func (routes endpointSecretRoutes) agentDevice(writer http.ResponseWriter, request *http.Request) (string, bool) {
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return "", false
	}
	deviceID, err := routes.config.AgentAuthority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return "", false
	}
	if err != nil || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return "", false
	}
	return deviceID, true
}

func (routes endpointSecretRoutes) validOwnerRead(request *http.Request) bool {
	return request != nil && emptyBody(request) && request.URL.RawQuery == "" && !headerPresent(request, "Content-Type") && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key") && ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") && ownerTransportHeader(request, "Sec-Fetch-Mode", "cors")
}

func (routes endpointSecretRoutes) validOwnerMutation(request *http.Request) bool {
	return routes.browser.validSchemaRequest(request) && !headerPresent(request, "Content-Encoding") && !headerPresent(request, "Idempotency-Key")
}

func (routes endpointSecretRoutes) ownerFailure(writer http.ResponseWriter, err error) {
	var rollout controlsecret.AgentRolloutTargetError
	switch {
	case errors.Is(err, controlsecret.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, controlsecret.ErrForbidden):
		writeNoStoreJSON(writer, http.StatusForbidden, map[string]string{"error": "forbidden"})
	case errors.Is(err, controlsecret.ErrNotFound):
		writeNoStoreJSON(writer, http.StatusNotFound, map[string]string{"error": "not-found"})
	case errors.As(err, &rollout):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "agent-rollout-target", "cause": agentRolloutCause(rollout.Rollout), "retryable": false})
	case errors.Is(err, targetplatform.ErrLinux):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "invalid-state", "cause": linuxTargetCause, "retryable": false})
	case errors.Is(err, controlsecret.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "invalid-state"})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

// agentRolloutCause names the group whose rollout refused a secret. The console
// shows a cause only when it is one line of at most 240 characters. Quoting
// keeps a group name on that line but can expand it, so a name that no longer
// fits is shortened.
func agentRolloutCause(name string) string {
	const format = "The automatic agent rollout of %s adds agents to a chosen group. Change that rollout or choose another group."
	room := 240 - len(fmt.Sprintf(format, ""))
	quoted := strconv.Quote(name)
	for runes := []rune(name); len(quoted) > room && len(runes) > 0; {
		runes = runes[:len(runes)-1]
		quoted = strconv.Quote(string(runes) + "…")
	}
	return fmt.Sprintf(format, quoted)
}

func (routes endpointSecretRoutes) agentFailure(writer http.ResponseWriter, err error) {
	if errors.Is(err, controlsecret.ErrInvalid) {
		agentSchemaFailure(writer)
		return
	}
	if errors.Is(err, controlsecret.ErrConflict) {
		writeNoStoreJSON(writer, http.StatusConflict, map[string]string{"error": "authoritative-state-unavailable"})
		return
	}
	writeFailure(writer, FailureSet{Dependency: err})
}

func decodeExact(raw []byte, destination any, fields ...string) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(destination) != nil {
		return false
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(fields) {
		return false
	}
	for _, field := range fields {
		if _, ok := object[field]; !ok {
			return false
		}
	}
	return true
}

func exactNested(raw []byte, field string, nested ...string) bool {
	var outer map[string]json.RawMessage
	if json.Unmarshal(raw, &outer) != nil {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(outer[field], &object) != nil || len(object) != len(nested) {
		return false
	}
	for _, name := range nested {
		if _, ok := object[name]; !ok {
			return false
		}
	}
	return true
}
