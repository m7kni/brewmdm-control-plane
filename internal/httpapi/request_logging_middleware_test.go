package httpapi

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestRequestLoggingMiddlewareDoesNotPublishAResponseAfterClientCancellation(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusUnauthorized)
		_, _ = writer.Write([]byte("must not reach the cancelled client"))
	}))

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	request := httptest.NewRequest(http.MethodGet, "/api/v1/operations", nil).WithContext(ctx)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)

	event := decodeRequestLog(t, output.Bytes())
	if got := event["http.response.status_code"]; got != float64(499) {
		t.Fatalf("cancelled request status = %#v, want 499", got)
	}
	if response.Code == http.StatusUnauthorized || response.Body.Len() != 0 {
		t.Fatalf("cancelled client received status=%d body=%q", response.Code, response.Body.String())
	}

	withoutLogger := RequestLoggingMiddleware(nil)(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusServiceUnavailable)
		_, _ = writer.Write([]byte("must remain suppressed"))
	}))
	response = httptest.NewRecorder()
	withoutLogger.ServeHTTP(response, request)
	if response.Code == http.StatusServiceUnavailable || response.Body.Len() != 0 {
		t.Fatalf("logger-free canceled client received status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestRequestLoggingMiddlewareUsesDirectPeerAddressAndTrustedAttribution(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(logger))
	router.Get("/api/v1/test", func(writer http.ResponseWriter, request *http.Request) {
		if !SetTrustedRequestDevice(request.Context(), "123e4567-e89b-42d3-a456-426614174000") {
			t.Fatal("trusted device attribution was unavailable")
		}
		writer.WriteHeader(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/api/v1/test?claimCode=must-not-log", nil)
	request.RemoteAddr = "192.0.2.14:4444"
	request.Header.Set("Forwarded", "for=198.51.100.99")
	request.Header.Set("X-Forwarded-For", "198.51.100.98")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Header().Get(requestIDHeader) == "" {
		t.Fatal("response is missing request id")
	}

	event := decodeRequestLog(t, output.Bytes())
	if got := event["network.peer.address"]; got != "192.0.2.14" {
		t.Fatalf("network.peer.address = %#v, want direct peer IP", got)
	}
	if got := event["http.route"]; got != "/api/v1/test" {
		t.Fatalf("http.route = %#v", got)
	}
	if got := event["http.response.status_code"]; got != float64(http.StatusNoContent) {
		t.Fatalf("http.response.status_code = %#v", got)
	}
	if got := event["brewmdm.authenticated.device.id"]; got != "123e4567-e89b-42d3-a456-426614174000" {
		t.Fatalf("brewmdm.authenticated.device.id = %#v", got)
	}
	encoded := output.String()
	for _, forbidden := range []string{"198.51.100.99", "198.51.100.98", "claimCode", "must-not-log"} {
		if bytes.Contains([]byte(encoded), []byte(forbidden)) {
			t.Fatalf("request log contains %q: %s", forbidden, encoded)
		}
	}
}

func TestRequestLoggingMiddlewareMintsRequestIDIntoContextAndResponse(t *testing.T) {
	t.Parallel()
	handler := RequestLoggingMiddleware(nil)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestID := RequestID(request.Context())
		if requestID == "" {
			t.Fatal("request context is missing request id")
		}
		if got := writer.Header().Get(requestIDHeader); got != requestID {
			t.Fatalf("response request id = %q, context request id = %q", got, requestID)
		}
		writer.WriteHeader(http.StatusNoContent)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusNoContent || response.Header().Get(requestIDHeader) == "" {
		t.Fatalf("response=%d headers=%v", response.Code, response.Header())
	}
}

func TestRequestLoggingMiddlewareJoinsTransactionFailureToAccessLog(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !obs.RecordTransactionFailure(request.Context(), obs.TransactionDomainApplication, obs.TransactionBegin) {
			t.Fatal("transaction event not emitted")
		}
		writer.WriteHeader(http.StatusServiceUnavailable)
	}))
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
	requestID := response.Header().Get("X-Request-ID")
	if requestID == "" {
		t.Fatal("response lacks request ID")
	}
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		var event map[string]any
		if err := json.Unmarshal(line, &event); err != nil {
			t.Fatal(err)
		}
		if event["http.request.id"] != requestID {
			t.Fatalf("event %v not correlated with response ID %q", event["event.kind"], requestID)
		}
	}
}

func TestRequestLoggingMiddlewareOmitsMalformedPeerAddress(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}))

	request := httptest.NewRequest(http.MethodPost, "/opaque/path?token=must-not-log", nil)
	request.RemoteAddr = "not a peer address"
	handler.ServeHTTP(httptest.NewRecorder(), request)

	event := decodeRequestLog(t, output.Bytes())
	if _, found := event["network.peer.address"]; found {
		t.Fatalf("network.peer.address = %#v, want omitted", event["network.peer.address"])
	}
	if _, found := event["http.route"]; found {
		t.Fatalf("http.route = %#v, want no untrusted raw path", event["http.route"])
	}
	if bytes.Contains(output.Bytes(), []byte("must-not-log")) {
		t.Fatalf("request log contains query value: %s", output.String())
	}
}

func TestRequestLoggingMiddlewareUsesDirectPeerHostnameWhenNoIPIsAvailable(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.WriteHeader(http.StatusOK)
	}))

	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "macos26.lab.example:4444"
	handler.ServeHTTP(httptest.NewRecorder(), request)

	event := decodeRequestLog(t, output.Bytes())
	if got := event["network.peer.name"]; got != "macos26.lab.example" {
		t.Fatalf("network.peer.name = %#v", got)
	}
	if _, found := event["network.peer.address"]; found {
		t.Fatalf("network.peer.address = %#v, want omitted", event["network.peer.address"])
	}
}

func TestSetTrustedRequestDeviceRejectsUntrustedIdentifier(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if SetTrustedRequestDevice(request.Context(), "attacker-controlled") {
			t.Fatal("untrusted device identifier was accepted")
		}
		writer.WriteHeader(http.StatusOK)
	}))

	handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	event := decodeRequestLog(t, output.Bytes())
	if _, found := event["brewmdm.authenticated.device.id"]; found {
		t.Fatalf("brewmdm.authenticated.device.id = %#v, want omitted", event["brewmdm.authenticated.device.id"])
	}
}

func TestRequestLoggingMiddlewareAddsDebugStartWithoutReplacingInfoCompletion(t *testing.T) {
	t.Parallel()
	recordsAt := func(level slog.Level) (int, int) {
		var output bytes.Buffer
		logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: level}))
		handler := RequestLoggingMiddleware(logger)(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNoContent) }))
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		records, completions := 0, 0
		scanner := bufio.NewScanner(&output)
		for scanner.Scan() {
			records++
			var event map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
				t.Fatal(err)
			}
			if event["msg"] == "brewmdm.http.request.completed" {
				completions++
			}
		}
		if err := scanner.Err(); err != nil {
			t.Fatal(err)
		}
		return records, completions
	}
	debugRecords, debugCompletions := recordsAt(slog.LevelDebug)
	infoRecords, infoCompletions := recordsAt(slog.LevelInfo)
	if debugRecords <= infoRecords || debugCompletions != 1 || infoCompletions != 1 {
		t.Fatalf("debug=%d/%d info=%d/%d, want extra debug record and retained completion", debugRecords, debugCompletions, infoRecords, infoCompletions)
	}
}

func decodeRequestLog(t *testing.T, output []byte) map[string]any {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal(output, &event); err != nil {
		t.Fatalf("decode request log %q: %v", output, err)
	}
	if event["msg"] != "brewmdm.http.request.completed" {
		t.Fatalf("message = %#v", event["msg"])
	}
	return event
}
