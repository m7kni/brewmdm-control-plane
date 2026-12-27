package httpapi

import (
	"context"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
	wire "github.com/m7kni/brewmdm-protocol/go/companionnotices"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// AgentNoticeService is the device half of companion messages (#1575). The
// daemon's device session is the only authority: it reads what the companion
// shows and reports what a local user did with a message. It starts nothing.
type AgentNoticeService interface {
	Notices(context.Context, endpoint.SessionTokenDigest, int64) ([]byte, error)
	Report(context.Context, endpoint.SessionTokenDigest, devicemessage.ReceiptInput) ([]byte, error)
}

// AgentPendingNativeUpdates reads the response and its authenticated device
// from the same snapshot. This read has no local-user input or receipt.
type AgentPendingNativeUpdates interface {
	ReadPendingNativeUpdates(context.Context, endpoint.SessionTokenDigest) ([]byte, string, error)
}

// AgentNoticeRoutesConfig mounts the device-session routes.
type AgentNoticeRoutesConfig struct {
	Authority     AgentSessionAuthorizer
	Service       AgentNoticeService
	PendingNative AgentPendingNativeUpdates
}

const (
	agentNoticesQueryPath         = "/agent/v1/notices/query"
	agentNoticesReceiptsPath      = "/agent/v1/notices/receipts"
	agentPendingNativeUpdatesPath = "/agent/v1/notices/pending-native-updates"
)

// MountAgentNoticeRoutes registers the device-session routes. Serving
// composition mounts them only at the bound agent origin.
func MountAgentNoticeRoutes(router chi.Router, config AgentNoticeRoutesConfig) error {
	if router == nil || config.Authority == nil || config.Service == nil {
		return errors.New("complete agent notice dependencies are required")
	}
	routes := agentNoticeRoutes{authority: config.Authority, service: config.Service, pendingNative: config.PendingNative}
	router.Post(agentNoticesQueryPath, routes.query)
	router.Post(agentNoticesReceiptsPath, routes.report)
	router.Get(agentPendingNativeUpdatesPath, routes.pendingNativeUpdates)
	return nil
}

type agentNoticeRoutes struct {
	authority     AgentSessionAuthorizer
	service       AgentNoticeService
	pendingNative AgentPendingNativeUpdates
}

func (routes agentNoticeRoutes) authorizedBody(writer http.ResponseWriter, request *http.Request) (endpoint.SessionTokenDigest, []byte, bool) {
	if request.URL.RawQuery != "" || request.URL.ForceQuery || !exactSingletonHeader(request, "Content-Type", "application/json") ||
		headerPresent(request, "Content-Encoding") || headerPresent(request, "Idempotency-Key") {
		agentSchemaFailure(writer)
		return nil, nil, false
	}
	digest, _, ok := agentBearerDigests(request)
	if !ok {
		agentAuthenticationFailure(writer)
		return nil, nil, false
	}
	deviceID, err := routes.authority.Authorize(request.Context(), endpoint.SessionTokenDigest(digest))
	if errors.Is(err, ErrAgentSessionUnauthorized) {
		agentAuthenticationFailure(writer)
		return nil, nil, false
	}
	if err != nil || !canonicalid.Valid(deviceID) {
		writeFailure(writer, FailureSet{Dependency: ErrAgentSessionUnavailable})
		return nil, nil, false
	}
	SetTrustedRequestDevice(request.Context(), deviceID)
	raw, ok := readAgentBody(writer, request, int64(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes))
	return endpoint.SessionTokenDigest(digest), raw, ok
}

func (routes agentNoticeRoutes) query(writer http.ResponseWriter, request *http.Request) {
	digest, raw, ok := routes.authorizedBody(writer, request)
	if !ok {
		return
	}
	query, err := wire.DecodeQueryRequestV1(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	notices, err := routes.service.Notices(request.Context(), digest, int64(query.LocalUser.UID)) // #nosec G115 -- the protocol decoder bounds the UID to uint32.
	if err != nil {
		writeAgentNoticeFailure(writer, err)
		return
	}
	writeAgentNoticeSuccess(writer, notices)
}

func (routes agentNoticeRoutes) report(writer http.ResponseWriter, request *http.Request) {
	digest, raw, ok := routes.authorizedBody(writer, request)
	if !ok {
		return
	}
	report, err := wire.DecodeReceiptRequestV1(raw)
	if err != nil {
		agentSchemaFailure(writer)
		return
	}
	input := devicemessage.ReceiptInput{MessageID: report.MessageID, Event: string(report.Event), LocalUID: int64(report.LocalUser.UID)} // #nosec G115 -- the protocol decoder bounds the UID to uint32.
	receipt, err := routes.service.Report(request.Context(), digest, input)
	if err != nil {
		writeAgentNoticeFailure(writer, err)
		return
	}
	writeAgentNoticeSuccess(writer, receipt)
}

func (routes agentNoticeRoutes) pendingNativeUpdates(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 ||
		headerPresent(r, "Content-Type") || headerPresent(r, "Content-Encoding") || headerPresent(r, "Idempotency-Key") {
		agentSchemaFailure(w)
		return
	}
	digest, _, ok := agentBearerDigests(r)
	if !ok {
		agentAuthenticationFailure(w)
		return
	}
	if routes.pendingNative == nil {
		if authorizeEndpointUpdateAgent(w, r, routes.authority, endpoint.SessionTokenDigest(digest)) {
			writeFailure(w, FailureSet{Dependency: pkgcatalogue.ErrDeliveryUnavailable})
		}
		return
	}
	raw, deviceID, err := routes.pendingNative.ReadPendingNativeUpdates(r.Context(), endpoint.SessionTokenDigest(digest))
	switch {
	case errors.Is(err, pkgcatalogue.ErrForbidden):
		agentAuthenticationFailure(w)
	case err != nil || !canonicalid.Valid(deviceID):
		writeFailure(w, FailureSet{Dependency: pkgcatalogue.ErrDeliveryUnavailable})
	default:
		SetTrustedRequestDevice(r.Context(), deviceID)
		writeAgentNoticeSuccess(w, raw)
	}
}

// Use the checked bytes without adding a framing newline.
func writeAgentNoticeSuccess(writer http.ResponseWriter, raw []byte) {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Type", "application/json")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	ensureRequestID(writer)
	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write(raw) // #nosec G705 -- strict protocol JSON; the client renders text literally.
}

// writeAgentNoticeFailure maps the closed service errors. A retriable
// device-authority change is the 503 the daemon already retries.
func writeAgentNoticeFailure(writer http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, devicemessage.ErrInvalid):
		agentSchemaFailure(writer)
	case errors.Is(err, devicemessage.ErrForbidden):
		agentAuthenticationFailure(writer)
	case errors.Is(err, devicemessage.ErrNotFound):
		writeFailure(writer, FailureSet{Resource: err})
	case errors.Is(err, devicemessage.ErrQuota):
		writeFailure(writer, FailureSet{State: err})
	default:
		writeFailure(writer, FailureSet{Dependency: err})
	}
}
