package httpapi

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/ubuntuupdates"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

const (
	agentUbuntuUpdatesStatusPath  = "/agent/v1/ubuntu-security-updates/status"
	agentUbuntuUpdatesWorkPath    = "/agent/v1/ubuntu-security-updates/work"
	agentUbuntuUpdatesResultsPath = "/agent/v1/ubuntu-security-updates/results"

	ubuntuUpdatesDevicePath      = "/api/v1/devices/{deviceId}/ubuntu-security-updates"
	ubuntuUpdatesDevicePlanPath  = "/api/v1/devices/{deviceId}/ubuntu-security-updates/plan"
	ubuntuUpdatesListPath        = "/api/v1/ubuntu-security-updates"
	ubuntuUpdatesDetailPath      = "/api/v1/ubuntu-security-updates/{runId}"
	ubuntuUpdatesCancelPath      = "/api/v1/ubuntu-security-updates/{runId}/cancel"
	ubuntuUpdatesMaxRequestBytes = 524288
	ubuntuUpdatesMaxIdempotency  = 256
)

// AgentUbuntuUpdateService serves Ubuntu security update status, work and
// results for active Linux devices.
type AgentUbuntuUpdateService interface {
	RecordStatus(context.Context, endpoint.SessionTokenDigest, []byte) error
	NextWork(context.Context, endpoint.SessionTokenDigest) (*ubuntuupdates.WorkDocument, error)
	RecordResult(context.Context, endpoint.SessionTokenDigest, []byte) (ubuntuupdates.ResultReceipt, error)
}

// AgentUbuntuUpdateRoutesConfig mounts the three Ubuntu security update agent routes.
type AgentUbuntuUpdateRoutesConfig struct {
	Authority AgentSessionAuthorizer
	Service   AgentUbuntuUpdateService
}

// MountAgentUbuntuUpdateRoutes mounts all three agent routes or none.
func MountAgentUbuntuUpdateRoutes(router chi.Router, config *AgentUbuntuUpdateRoutesConfig) error {
	if config == nil {
		return nil
	}
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("ubuntu security update agent route dependencies are required")
	}
	routes := agentUbuntuUpdateRoutes{
		authority: agentWaveTwoRoutes{authority: config.Authority},
		service:   config.Service,
	}
	router.Put(agentUbuntuUpdatesStatusPath, routes.status)
	router.Get(agentUbuntuUpdatesWorkPath, routes.work)
	router.Post(agentUbuntuUpdatesResultsPath, routes.results)
	return nil
}

type agentUbuntuUpdateRoutes struct {
	authority agentWaveTwoRoutes
	service   AgentUbuntuUpdateService
}

func (routes agentUbuntuUpdateRoutes) device(writer http.ResponseWriter, request *http.Request) (endpoint.SessionTokenDigest, bool) {
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return nil, false
	}
	token := endpoint.SessionTokenDigest(digest)
	return token, routes.authority.authorize(writer, request, token)
}

func (routes agentUbuntuUpdateRoutes) document(writer http.ResponseWriter, request *http.Request, maximum uint64) (endpoint.SessionTokenDigest, []byte, bool) {
	if !exactSingletonHeader(request, "Content-Type", "application/json") ||
		headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Idempotency-Key") ||
		request.URL.RawQuery != "" || request.URL.ForceQuery || request.Body == nil {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	digest, ok := routes.device(writer, request)
	if !ok {
		return nil, nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(request.Body, int64(maximum)+1)) // #nosec G115 -- protocol byte bound.
	if err != nil {
		writeFailure(writer, FailureSet{Dependency: err})
		return nil, nil, false
	}
	if uint64(len(raw)) > maximum {
		writeAgentUbuntuUpdateFailure(writer, ubuntuupdates.ErrInvalid)
		return nil, nil, false
	}
	return digest, raw, true
}

func (routes agentUbuntuUpdateRoutes) status(writer http.ResponseWriter, request *http.Request) {
	digest, raw, ok := routes.document(writer, request, protocol.UbuntuSecurityUpdateV1StatusBytes)
	if !ok {
		return
	}
	if err := routes.service.RecordStatus(request.Context(), digest, raw); err != nil {
		writeAgentUbuntuUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(http.StatusNoContent)
}

func (routes agentUbuntuUpdateRoutes) work(writer http.ResponseWriter, request *http.Request) {
	if headerPresent(request, "Content-Type") ||
		headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Idempotency-Key") ||
		request.URL.RawQuery != "" || request.URL.ForceQuery || !emptyBody(request) {
		agentSchemaFailure(writer)
		return
	}
	digest, ok := routes.device(writer, request)
	if !ok {
		return
	}
	doc, err := routes.service.NextWork(request.Context(), digest)
	if err != nil {
		writeAgentUbuntuUpdateFailure(writer, err)
		return
	}
	writer.Header().Set("Cache-Control", "no-store")
	if doc == nil {
		writer.WriteHeader(http.StatusNoContent)
		return
	}
	writer.Header().Set("ETag", strconv.Quote(doc.Digest))
	writeExactJSON(writer, doc.Envelope)
}

func (routes agentUbuntuUpdateRoutes) results(writer http.ResponseWriter, request *http.Request) {
	digest, raw, ok := routes.document(writer, request, protocol.UbuntuSecurityUpdateV1ResultBytes)
	if !ok {
		return
	}
	receipt, err := routes.service.RecordResult(request.Context(), digest, raw)
	if err != nil {
		writeAgentUbuntuUpdateFailure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, receipt)
}

func writeAgentUbuntuUpdateFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ubuntuupdates.ErrInvalid):
		writeNoStoreJSON(writer, http.StatusUnprocessableEntity, map[string]any{"error": "ubuntu-security-update-refused"})
	case errors.Is(err, ubuntuupdates.ErrConflict):
		writeNoStoreJSON(writer, http.StatusConflict, map[string]any{"error": "ubuntu-security-update-conflict"})
	case errors.Is(err, ubuntuupdates.ErrUnauthorized):
		agentAuthenticationFailure(writer)
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

// UbuntuUpdateService serves console and automation endpoints for authorised
// Ubuntu 24.04 security updates.
type UbuntuUpdateService interface {
	GetDeviceOverview(context.Context, auth.Session, string) (ubuntuupdates.DeviceOverview, error)
	PreviewPlan(context.Context, auth.Session, string, ubuntuupdates.PlanInput) (ubuntuupdates.PlanPreview, error)
	CreateRequest(context.Context, auth.Session, string, string, ubuntuupdates.CreateRequestInput) (ubuntuupdates.CreateRequestResult, error)
	ListRequests(context.Context, auth.Session, ubuntuupdates.ListFilter) (ubuntuupdates.RequestList, error)
	GetRequest(context.Context, auth.Session, string) (ubuntuupdates.RequestDetail, error)
	CancelRequest(context.Context, auth.Session, string) (ubuntuupdates.RequestDetail, error)
}

// UbuntuUpdateRoutesConfig mounts the six console/automation Ubuntu security
// update routes.
type UbuntuUpdateRoutesConfig struct {
	Sessions       OwnerEnrollmentSessions
	Service        UbuntuUpdateService
	ExpectedOrigin string
	RequestBytes   uint64
}

// MountUbuntuUpdateRoutes mounts all six console and automation routes or none.
func MountUbuntuUpdateRoutes(router chi.Router, config *UbuntuUpdateRoutesConfig) error {
	if config == nil {
		return nil
	}
	requestBytes := config.RequestBytes
	if requestBytes == 0 {
		requestBytes = ubuntuUpdatesMaxRequestBytes
	}
	if router == nil || config.Sessions == nil || config.Service == nil || !validHTTPSOrigin(config.ExpectedOrigin) || requestBytes > math.MaxInt64 {
		return errors.New("ubuntu security update console route dependencies are required")
	}
	routes := ubuntuUpdateRoutes{
		browser:      ownerEnrollmentRoutes{sessions: config.Sessions, expectedOrigin: config.ExpectedOrigin},
		service:      config.Service,
		requestBytes: requestBytes,
	}
	router.Method(http.MethodGet, ubuntuUpdatesDevicePath, agentOperation{authz.FleetRead, routes.deviceOverview})
	router.Method(http.MethodPost, ubuntuUpdatesDevicePlanPath, agentOperation{authz.OperationsCreate, routes.previewPlan})
	router.Method(http.MethodPost, ubuntuUpdatesDevicePath, agentOperation{authz.OperationsCreate, routes.createRequest})
	router.Method(http.MethodGet, ubuntuUpdatesListPath, agentOperation{authz.OperationsRead, routes.listRequests})
	router.Method(http.MethodGet, ubuntuUpdatesDetailPath, agentOperation{authz.OperationsRead, routes.getRequest})
	router.Method(http.MethodPost, ubuntuUpdatesCancelPath, agentOperation{authz.OperationsCancel, routes.cancelRequest})
	return nil
}

type ubuntuUpdateRoutes struct {
	browser      ownerEnrollmentRoutes
	service      UbuntuUpdateService
	requestBytes uint64
}

func (routes ubuntuUpdateRoutes) failure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ubuntuupdates.ErrInvalid):
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
	case errors.Is(err, ubuntuupdates.ErrForbidden):
		writeFailure(writer, FailureSet{Authorization: err})
	case errors.Is(err, ubuntuupdates.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, ubuntuupdates.ErrConflict):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}

func (routes ubuntuUpdateRoutes) readRequest(writer http.ResponseWriter, request *http.Request, allowQuery bool) (auth.Session, bool) {
	if request == nil ||
		headerPresent(request, "Content-Type") ||
		headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Idempotency-Key") ||
		!ownerTransportHeader(request, "Sec-Fetch-Site", "same-origin") ||
		!ownerTransportHeader(request, "Sec-Fetch-Mode", "cors") ||
		(!allowQuery && (request.URL.RawQuery != "" || request.URL.ForceQuery)) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, false
	}
	return routes.browser.authorizeRequest(writer, request)
}

func validUbuntuIdempotencyKey(request *http.Request) (string, bool) {
	values := request.Header.Values("Idempotency-Key")
	if len(values) != 1 {
		return "", false
	}
	key := values[0]
	if len(key) == 0 || len(key) > ubuntuUpdatesMaxIdempotency || strings.TrimSpace(key) != key {
		return "", false
	}
	for i := range len(key) {
		b := key[i]
		if b < 0x21 || b > 0x7e {
			return "", false
		}
	}
	return key, true
}

func (routes ubuntuUpdateRoutes) writeRequest(writer http.ResponseWriter, request *http.Request) (auth.Session, []byte, bool) {
	if !routes.browser.validSchemaRequest(request) ||
		request.URL.RawQuery != "" || request.URL.ForceQuery ||
		headerPresent(request, "Content-Encoding") ||
		headerPresent(request, "Idempotency-Key") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(routes.requestBytes))) // #nosec G115 -- bounded to MaxInt64.
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, body, ok
}

func (routes ubuntuUpdateRoutes) writeIdempotentRequest(writer http.ResponseWriter, request *http.Request) (auth.Session, []byte, string, bool) {
	if !routes.browser.validSchemaRequest(request) ||
		request.URL.RawQuery != "" || request.URL.ForceQuery ||
		headerPresent(request, "Content-Encoding") {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, "", false
	}
	idempotencyKey, ok := validUbuntuIdempotencyKey(request)
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest, Parameter: "Idempotency-Key"})
		return auth.Session{}, nil, "", false
	}
	body, err := io.ReadAll(http.MaxBytesReader(writer, request.Body, int64(routes.requestBytes))) // #nosec G115 -- bounded to MaxInt64.
	if err != nil {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return auth.Session{}, nil, "", false
	}
	session, ok := routes.browser.authorizeRequest(writer, request)
	return session, body, idempotencyKey, ok
}

func (routes ubuntuUpdateRoutes) deviceOverview(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.readRequest(writer, request, false)
	if !ok {
		return
	}
	overview, err := routes.service.GetDeviceOverview(request.Context(), session, chi.URLParam(request, "deviceId"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, overview)
}

func (routes ubuntuUpdateRoutes) previewPlan(writer http.ResponseWriter, request *http.Request) {
	session, body, ok := routes.writeRequest(writer, request)
	if !ok {
		return
	}
	var input ubuntuupdates.PlanInput
	if !decodeClosed(body, &input) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	preview, err := routes.service.PreviewPlan(request.Context(), session, chi.URLParam(request, "deviceId"), input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, preview)
}

func (routes ubuntuUpdateRoutes) createRequest(writer http.ResponseWriter, request *http.Request) {
	session, body, idempotencyKey, ok := routes.writeIdempotentRequest(writer, request)
	if !ok {
		return
	}
	var input ubuntuupdates.CreateRequestInput
	if !decodeClosed(body, &input) {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	created, err := routes.service.CreateRequest(request.Context(), session, chi.URLParam(request, "deviceId"), idempotencyKey, input)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	status := http.StatusCreated
	if created.Replayed {
		status = http.StatusOK
	}
	writeNoStoreJSON(writer, status, created)
}

func parseUbuntuUpdateListFilter(values url.Values) (ubuntuupdates.ListFilter, bool) {
	var filter ubuntuupdates.ListFilter
	for name, list := range values {
		if len(list) != 1 {
			return filter, false
		}
		value := list[0]
		switch name {
		case "deviceId":
			if !canonicalid.Valid(value) {
				return filter, false
			}
			filter.DeviceID = value
		case "state":
			if !ubuntuupdates.ValidRequestState(value) {
				return filter, false
			}
			filter.State = value
		case "limit":
			limit, err := strconv.Atoi(value)
			if err != nil || limit < 1 || limit > 100 {
				return filter, false
			}
			filter.Limit = limit
		case "before":
			at, err := time.Parse(time.RFC3339Nano, value)
			if err != nil {
				return filter, false
			}
			filter.Before = &at
		case "beforeRunId":
			if !canonicalid.Valid(value) {
				return filter, false
			}
			filter.BeforeRunID = value
		default:
			return filter, false
		}
	}
	if (filter.Before != nil) != (filter.BeforeRunID != "") {
		return filter, false
	}
	return filter, true
}

func (routes ubuntuUpdateRoutes) listRequests(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.readRequest(writer, request, true)
	if !ok {
		return
	}
	filter, ok := parseUbuntuUpdateListFilter(request.URL.Query())
	if !ok {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	list, err := routes.service.ListRequests(request.Context(), session, filter)
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, list)
}

func (routes ubuntuUpdateRoutes) getRequest(writer http.ResponseWriter, request *http.Request) {
	session, ok := routes.readRequest(writer, request, false)
	if !ok {
		return
	}
	detail, err := routes.service.GetRequest(request.Context(), session, chi.URLParam(request, "runId"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, detail)
}

func (routes ubuntuUpdateRoutes) cancelRequest(writer http.ResponseWriter, request *http.Request) {
	session, body, ok := routes.writeRequest(writer, request)
	if !ok {
		return
	}
	var empty map[string]any
	if !decodeClosed(body, &empty) || empty == nil || len(empty) != 0 {
		writeFailure(writer, FailureSet{Schema: errInvalidRequest})
		return
	}
	detail, err := routes.service.CancelRequest(request.Context(), session, chi.URLParam(request, "runId"))
	if err != nil {
		routes.failure(writer, err)
		return
	}
	writeNoStoreJSON(writer, http.StatusOK, detail)
}
