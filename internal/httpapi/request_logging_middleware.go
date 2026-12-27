package httpapi

import (
	"bufio"
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/catalogue"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

type requestLogAttributionKey struct{}
type requestIDKey struct{}

const requestIDHeader = "X-Request-ID"
const clientClosedRequestStatus = 499

// RequestID returns the server-minted correlation identifier for a request.
// An empty result means the request was not passed through the HTTP boundary.
func RequestID(ctx context.Context) string {
	value, _ := ctx.Value(requestIDKey{}).(string)
	return value
}

func ensureRequestID(writer http.ResponseWriter) string {
	if value := writer.Header().Get(requestIDHeader); value != "" {
		return value
	}
	value := uuid.NewString()
	writer.Header().Set(requestIDHeader, value)
	return value
}

// RequestLoggingMiddleware emits a structured access log after every request.
//
// It only reads RemoteAddr for peer attribution. No forwarding header is read
// here: the trusted-proxy contract (see clientaddr) has already put the client a
// configured proxy names into RemoteAddr.
//
// This is a log-only boundary. Its peer and authenticated identity attributes
// must not be projected to metrics or traces.
func RequestLoggingMiddleware(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			requestID := uuid.NewString()
			writer.Header().Set(requestIDHeader, requestID)
			request = request.WithContext(obs.WithRequestID(context.WithValue(request.Context(), requestIDKey{}, requestID), requestID))
			var attribution *requestLogAttribution
			if logger != nil {
				attribution = &requestLogAttribution{}
				request = request.WithContext(obs.WithLogger(context.WithValue(request.Context(), requestLogAttributionKey{}, attribution), logger))
				attribution.bind(request.Context(), nil)
				_ = obs.RecordRequestStarted(request.Context(), observedRequestMethod(request.Method))
			}
			captured := &requestLogStatusWriter{ResponseWriter: writer, context: request.Context(), status: http.StatusOK, attribution: attribution}
			started := time.Now()
			next.ServeHTTP(captured, request)
			if logger == nil {
				return
			}

			attributes := []any{
				"http.request.method", safeRequestMethod(request.Method),
				"http.response.status_code", captured.status,
				"http.server.request.duration_ms", time.Since(started).Milliseconds(),
				"http.request.id", requestID,
			}
			if captured.status == clientClosedRequestStatus && request.Context().Err() != nil {
				attributes = append(attributes, obs.FailureAttribute(request.Context().Err()))
			}
			if route := requestRoute(request.Context()); route != "" {
				attributes = append(attributes, "http.route", route)
			}
			peerAddress, peerName := directPeer(request.RemoteAddr)
			if peerAddress != "" {
				attributes = append(attributes, "network.peer.address", peerAddress)
			}
			if peerName != "" {
				attributes = append(attributes, "network.peer.name", peerName)
			}
			attributes = attribution.attributes(attributes)
			logger.InfoContext(request.Context(), "brewmdm.http.request.completed", attributes...)
		})
	}
}

func observedRequestMethod(method string) obs.Method {
	switch method {
	case http.MethodGet:
		return obs.MethodGet
	case http.MethodPost:
		return obs.MethodPost
	case http.MethodPut:
		return obs.MethodPut
	case http.MethodDelete:
		return obs.MethodDelete
	default:
		return ""
	}
}

// SetTrustedRequestDevice records a device identifier for the current request
// access log. Call it only after the route has established active device
// authority; it deliberately accepts no bearer token or user-provided value.
func SetTrustedRequestDevice(ctx context.Context, deviceID string) bool {
	if !canonicalid.Valid(deviceID) {
		return false
	}
	attribution, ok := ctx.Value(requestLogAttributionKey{}).(*requestLogAttribution)
	if !ok || attribution == nil {
		return false
	}
	attribution.setDevice(deviceID)
	return true
}

// Closed request-failure triples owned by this boundary rather than by obs. The
// catalogue keeps its own closed stage vocabulary, validated by catalogue; the
// device host gate has exactly one refusal.
const (
	failureSurfaceAgentCatalogue = "agent-catalogue"
	failureStepAgentCatalogue    = "service"
	failureSurfaceDeviceHostGate = "device-host-gate"
	failureStepDeviceHostRouting = "routing"
	failureCauseDeviceHostRefuse = "device_host_refused"
)

// SetTrustedRequestFailure attributes the current request to one closed
// (surface, step, cause) triple on the access log and the server span. Only a
// triple the obs vocabulary admits, with no optional status or code, is
// accepted. It records nothing else: the refusal itself is recorded by the
// domain that refused.
func SetTrustedRequestFailure(ctx context.Context, refusal obs.Refusal) bool {
	if refusal.Status != 0 || refusal.Code != "" || !obs.ValidRefusal(refusal) {
		return false
	}
	attribution, ok := ctx.Value(requestLogAttributionKey{}).(*requestLogAttribution)
	if !ok || attribution == nil {
		return false
	}
	attribution.setFailure(string(refusal.Surface), string(refusal.Step), string(refusal.Cause))
	return true
}

// SetTrustedRequestFailureReason records a closed, non-leaking catalogue
// failure stage as the request's failure triple.
func SetTrustedRequestFailureReason(ctx context.Context, reason catalogue.AgentFailureReason) bool {
	closed, ok := catalogue.AgentFailureReasonOf(catalogue.AgentUnavailable(reason))
	if !ok || closed != reason {
		return false
	}
	attribution, ok := ctx.Value(requestLogAttributionKey{}).(*requestLogAttribution)
	if !ok || attribution == nil {
		return false
	}
	attribution.setFailure(failureSurfaceAgentCatalogue, failureStepAgentCatalogue, string(reason))
	return true
}

// requestLogAttribution is the per-request record of closed attribution the
// access log and the server span carry. Every field is closed vocabulary or a
// canonical device UUID; nothing in it is derived from an error's text.
type requestLogAttribution struct {
	mu             sync.Mutex
	deviceID       string
	failureClass   obs.RequestFailureClass
	failureSurface string
	failureStep    string
	failureReason  string
	// observed is the innermost request context the boundary established, so a
	// record emitted from the attribution correlates with the server span.
	observed context.Context
	span     trace.Span
}

func (attribution *requestLogAttribution) bind(ctx context.Context, span trace.Span) {
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	attribution.observed = ctx
	if span != nil {
		attribution.span = span
	}
}

func (attribution *requestLogAttribution) context() context.Context {
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	return attribution.observed
}

func (attribution *requestLogAttribution) setFailure(surface, step, cause string) {
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	attribution.failureSurface, attribution.failureStep, attribution.failureReason = surface, step, cause
	if attribution.span != nil {
		attribution.span.SetAttributes(
			attribute.String("brewmdm.failure.surface", surface),
			attribute.String("brewmdm.failure.step", step),
			attribute.String("brewmdm.failure.reason", cause))
	}
}

func (attribution *requestLogAttribution) setFailureClass(class obs.RequestFailureClass) {
	if !obs.ValidRequestFailureClass(class) {
		return
	}
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	attribution.failureClass = class
	if attribution.span != nil {
		attribution.span.SetAttributes(attribute.String("brewmdm.failure.class", string(class)))
	}
}

func (attribution *requestLogAttribution) hasFailureCause() bool {
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	return attribution.failureReason != ""
}

func (attribution *requestLogAttribution) setDevice(deviceID string) {
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	attribution.deviceID = deviceID
}

func (attribution *requestLogAttribution) attributes(attributes []any) []any {
	attribution.mu.Lock()
	defer attribution.mu.Unlock()
	if attribution.deviceID != "" {
		attributes = append(attributes, "brewmdm.authenticated.device.id", attribution.deviceID)
	}
	if attribution.failureClass != "" {
		attributes = append(attributes, "brewmdm.failure.class", string(attribution.failureClass))
	}
	if attribution.failureReason != "" {
		attributes = append(attributes,
			"brewmdm.failure.surface", attribution.failureSurface,
			"brewmdm.failure.step", attribution.failureStep,
			"brewmdm.failure.reason", attribution.failureReason)
	}
	return attributes
}

// attributionOf finds the request attribution through the response writer
// chain. writeFailure has no request context, but every writer the boundary
// installs unwraps, so the failure it resolves can still be attributed.
func attributionOf(writer http.ResponseWriter) *requestLogAttribution {
	for depth := 0; writer != nil && depth < 16; depth++ {
		switch typed := writer.(type) {
		case *statusWriter:
			if typed.attribution != nil {
				return typed.attribution
			}
		case *requestLogStatusWriter:
			if typed.attribution != nil {
				return typed.attribution
			}
		}
		unwrapper, ok := writer.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return nil
		}
		writer = unwrapper.Unwrap()
	}
	return nil
}

type requestLogStatusWriter struct {
	http.ResponseWriter
	context     context.Context
	status      int
	wroteHeader bool
	attribution *requestLogAttribution
}

// Unwrap lets net/http.ResponseController reach transport deadlines without
// bypassing the logging writer's response/cancellation policy.
func (writer *requestLogStatusWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func (writer *requestLogStatusWriter) WriteHeader(status int) {
	if writer.wroteHeader {
		return
	}
	writer.wroteHeader = true
	if writer.context.Err() != nil {
		// 499 is access-log attribution only. The client has already closed the
		// request, so do not publish a late authentication or dependency failure.
		writer.status = clientClosedRequestStatus
		return
	}
	writer.status = status
	writer.ResponseWriter.WriteHeader(status)
}

func (writer *requestLogStatusWriter) Write(body []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	if writer.status == clientClosedRequestStatus {
		return len(body), nil
	}
	return writer.ResponseWriter.Write(body)
}

func (writer *requestLogStatusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	connection, buffered, err := http.NewResponseController(writer.ResponseWriter).Hijack()
	if err == nil {
		writer.status = http.StatusSwitchingProtocols
		writer.wroteHeader = true
	}
	return connection, buffered, err
}

func requestRoute(ctx context.Context) string {
	pattern := chi.RouteContext(ctx).RoutePattern()
	if pattern == "" || strings.ContainsAny(pattern, "\r\n") {
		return ""
	}
	return pattern
}

func directPeer(remoteAddr string) (address, hostname string) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		parsed, parseErr := netip.ParseAddr(remoteAddr)
		if parseErr != nil {
			return "", ""
		}
		return parsed.String(), ""
	}
	parsed, err := netip.ParseAddr(host)
	if err == nil {
		return parsed.String(), ""
	}
	if host == "" || strings.ContainsAny(host, "\x00\r\n") {
		return "", ""
	}
	return "", strings.ToLower(host)
}

func safeRequestMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return method
	default:
		return "OTHER"
	}
}
