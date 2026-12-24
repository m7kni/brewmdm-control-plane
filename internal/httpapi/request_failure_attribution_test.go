package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// freshnessRefusal stands in for the auth package's wrapped freshness refusal:
// it unwraps to the public sentinel and carries one closed cause.
type freshnessRefusal struct{ cause obs.AuthenticationCause }

func (freshnessRefusal) Error() string { return auth.ErrSessionUnavailable.Error() }
func (freshnessRefusal) Unwrap() error { return auth.ErrSessionUnavailable }
func (refusal freshnessRefusal) ClosedRefusal() obs.Refusal {
	return obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(refusal.cause)}
}

const failureAttributionSentinel = "pg-secret-detail-0f3a"

type observedFailureHarness struct {
	router http.Handler
	logs   *bytes.Buffer
	spans  *tracetest.SpanRecorder
}

func newObservedFailureHarness(t *testing.T, routes map[string]FailureSet) observedFailureHarness {
	t.Helper()
	handlers := make(map[string]http.HandlerFunc, len(routes))
	for path, failures := range routes {
		handlers[path] = func(writer http.ResponseWriter, _ *http.Request) { writeFailure(writer, failures) }
	}
	return newObservedHandlersHarness(t, handlers)
}

func newObservedHandlerHarness(t *testing.T, handler http.HandlerFunc) observedFailureHarness {
	t.Helper()
	return newObservedHandlersHarness(t, map[string]http.HandlerFunc{"/observed": handler})
}

func newObservedHandlersHarness(t *testing.T, handlers map[string]http.HandlerFunc) observedFailureHarness {
	t.Helper()
	logs := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader()))
	spans := tracetest.NewSpanRecorder()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
	t.Cleanup(func() { _ = meters.Shutdown(context.Background()); _ = traces.Shutdown(context.Background()) })
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	base := chi.NewRouter()
	for path, handler := range handlers {
		base.Get(path, handler)
	}
	router, err := ObserveHTTPRoutes(base, DeviceHostGateObservability{Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	return observedFailureHarness{router: router, logs: logs, spans: spans}
}

func (harness observedFailureHarness) serve(path string) (*httptest.ResponseRecorder, []map[string]any, map[attribute.Key]string) {
	logsBefore := harness.logs.Len()
	spansBefore := len(harness.spans.Ended())
	response := httptest.NewRecorder()
	harness.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
	var records []map[string]any
	for line := range strings.SplitSeq(strings.TrimSpace(harness.logs.String()[logsBefore:]), "\n") {
		var record map[string]any
		if json.Unmarshal([]byte(line), &record) == nil {
			records = append(records, record)
		}
	}
	server := map[attribute.Key]string{}
	for _, span := range harness.spans.Ended()[spansBefore:] {
		for _, kv := range span.Attributes() {
			server[kv.Key] = kv.Value.String()
		}
	}
	return response, records, server
}

func recordsNamed(records []map[string]any, message string) []map[string]any {
	var named []map[string]any
	for _, record := range records {
		if record["msg"] == message {
			named = append(named, record)
		}
	}
	return named
}

// normalizedResponse is the full response with the per-request correlation ID
// replaced, so two requests can be compared byte for byte.
func normalizedResponse(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	requestID := response.Header().Get(requestIDHeader)
	if requestID == "" {
		t.Fatal("response carries no request ID")
	}
	header := response.Header().Clone()
	header.Del(requestIDHeader)
	var out bytes.Buffer
	fmt.Fprintf(&out, "%d\n", response.Code)
	if err := header.Write(&out); err != nil {
		t.Fatal(err)
	}
	out.WriteString(strings.ReplaceAll(response.Body.String(), requestID, "<request-id>"))
	return out.String()
}

func TestResolvedFailureClassAndDomainCauseReachSpanAndAccessLog(t *testing.T) {
	t.Parallel()
	harness := newObservedFailureHarness(t, map[string]FailureSet{
		"/caused":            {Authorization: fmt.Errorf("authorize: %w", freshnessRefusal{cause: obs.CauseSessionFreshnessPrincipalUnresolved})},
		"/bare":              {Authorization: auth.ErrSessionUnavailable},
		"/caused-dependency": {Dependency: freshnessRefusal{cause: obs.CauseSessionFreshnessUnclassifiedRefusal}},
		"/schema":            {Schema: errors.New(failureAttributionSentinel), Parameter: "placement"},
	})

	caused, records, span := harness.serve("/caused")
	access := recordsNamed(records, "brewmdm.http.request.completed")
	if len(access) != 1 {
		t.Fatalf("access records = %d", len(access))
	}
	want := map[string]string{
		"brewmdm.failure.class": "authorization", "brewmdm.failure.surface": "session",
		"brewmdm.failure.step": "freshness", "brewmdm.failure.reason": "session-freshness-principal-unresolved",
	}
	for key, value := range want {
		if access[0][key] != value {
			t.Errorf("access log %s = %#v, want %q", key, access[0][key], value)
		}
		if span[attribute.Key(key)] != value {
			t.Errorf("server span %s = %q, want %q", key, span[attribute.Key(key)], value)
		}
	}
	if uncaused := recordsNamed(records, "brewmdm.http.failure.uncaused"); len(uncaused) != 0 {
		t.Errorf("a caused failure logged as uncaused: %v", uncaused)
	}

	// The response is byte-for-byte the response the bare sentinel produces,
	// and the response the same failure produces with no observation at all.
	bare, bareRecords, bareSpan := harness.serve("/bare")
	if normalizedResponse(t, caused) != normalizedResponse(t, bare) {
		t.Fatalf("caused response differs from bare response:\n%s\n---\n%s", normalizedResponse(t, caused), normalizedResponse(t, bare))
	}
	unobserved := httptest.NewRecorder()
	unobserved.Header().Set(requestIDHeader, "unobserved")
	writeFailure(unobserved, FailureSet{Authorization: fmt.Errorf("authorize: %w", freshnessRefusal{cause: obs.CauseSessionFreshnessPrincipalUnresolved})})
	if normalizedResponse(t, caused) != normalizedResponse(t, unobserved) {
		t.Fatalf("observation changed the response:\n%s\n---\n%s", normalizedResponse(t, caused), normalizedResponse(t, unobserved))
	}
	bareAccess := recordsNamed(bareRecords, "brewmdm.http.request.completed")
	if len(bareAccess) != 1 || bareAccess[0]["brewmdm.failure.class"] != "authorization" || bareSpan["brewmdm.failure.class"] != "authorization" {
		t.Errorf("bare failure class not attributed: %v %v", bareAccess, bareSpan)
	}
	if _, present := bareAccess[0]["brewmdm.failure.reason"]; present {
		t.Errorf("an uncaused failure invented a cause: %v", bareAccess[0])
	}

	_, dependencyRecords, dependencySpan := harness.serve("/caused-dependency")
	if uncaused := recordsNamed(dependencyRecords, "brewmdm.http.failure.uncaused"); len(uncaused) != 0 {
		t.Errorf("a dependency failure with a domain cause logged as uncaused: %v", uncaused)
	}
	if dependencySpan["brewmdm.failure.class"] != "dependency" || dependencySpan["brewmdm.failure.reason"] != "session-freshness-unclassified-refusal" {
		t.Errorf("caused dependency span = %v", dependencySpan)
	}

	_, schemaRecords, schemaSpan := harness.serve("/schema")
	if schemaSpan["brewmdm.failure.class"] != "schema" {
		t.Errorf("schema span = %v", schemaSpan)
	}
	for _, record := range schemaRecords {
		if encoded, _ := json.Marshal(record); bytes.Contains(encoded, []byte(failureAttributionSentinel)) {
			t.Errorf("error text reached a log: %s", encoded)
		}
	}
}

func TestUnknownToUnavailableCollapseLogsAtWarn(t *testing.T) {
	t.Parallel()
	harness := newObservedFailureHarness(t, map[string]FailureSet{
		"/unknown":    {Unknown: errors.New(failureAttributionSentinel)},
		"/dependency": {Dependency: errors.New(failureAttributionSentinel)},
	})
	for path, slot := range map[string]string{"/unknown": "unknown", "/dependency": "dependency"} {
		response, records, span := harness.serve(path)
		if response.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s status = %d", path, response.Code)
		}
		uncaused := recordsNamed(records, "brewmdm.http.failure.uncaused")
		access := recordsNamed(records, "brewmdm.http.request.completed")
		if len(uncaused) != 1 || len(access) != 1 {
			t.Fatalf("%s: uncaused=%d access=%d records=%v", path, len(uncaused), len(access), records)
		}
		record := uncaused[0]
		if record["level"] != "WARN" || record["event.kind"] != "request.failure.uncaused" || record["brewmdm.failure.class"] != "dependency" || record["brewmdm.failure.slot"] != slot {
			t.Errorf("%s uncaused record = %v", path, record)
		}
		if record["http.request.id"] == nil || record["http.request.id"] != access[0]["http.request.id"] {
			t.Errorf("%s uncaused record is not correlated with its request: %v vs %v", path, record, access[0])
		}
		if access[0]["brewmdm.failure.class"] != "dependency" || span["brewmdm.failure.class"] != "dependency" {
			t.Errorf("%s class not attributed: %v %v", path, access[0], span)
		}
		for _, record := range records {
			if encoded, _ := json.Marshal(record); bytes.Contains(encoded, []byte(failureAttributionSentinel)) {
				t.Errorf("%s error text reached a log: %s", path, encoded)
			}
		}
		for key, value := range span {
			if strings.Contains(value, failureAttributionSentinel) {
				t.Errorf("%s error text reached span attribute %s", path, key)
			}
		}
	}
}

// Real auth refusals, not stand-ins: the session gate's and a freshness
// predicate's closed causes must survive to the access log and span through
// writeFailure, with the response identical to the bare sentinel's.
func TestRealSessionRefusalCausesReachTheAccessLog(t *testing.T) {
	t.Parallel()
	var store *auth.Store
	gateErr := func(ctx context.Context) error {
		_, err := store.AuthorizeSession(ctx, make([]byte, 32), make([]byte, 32), auth.GeneralSession)
		return err
	}
	freshErr := func(ctx context.Context) error {
		return auth.RequireFreshGeneralSession(ctx, nil, uuid.Nil, uuid.Nil, time.Now())
	}
	harness := newObservedHandlersHarness(t, map[string]http.HandlerFunc{
		"/gate": func(writer http.ResponseWriter, request *http.Request) {
			writeFailure(writer, FailureSet{Authentication: gateErr(request.Context())})
		},
		"/fresh": func(writer http.ResponseWriter, request *http.Request) {
			writeFailure(writer, FailureSet{Authorization: freshErr(request.Context())})
		},
		"/bare-authentication": func(writer http.ResponseWriter, _ *http.Request) {
			writeFailure(writer, FailureSet{Authentication: auth.ErrSessionUnavailable})
		},
		"/bare-authorization": func(writer http.ResponseWriter, _ *http.Request) {
			writeFailure(writer, FailureSet{Authorization: auth.ErrSessionUnavailable})
		},
	})
	for path, want := range map[string]map[string]string{
		"/gate":  {"brewmdm.failure.class": "authentication", "brewmdm.failure.surface": "session", "brewmdm.failure.step": "authentication", "brewmdm.failure.reason": string(obs.CauseSessionStoreUnavailable)},
		"/fresh": {"brewmdm.failure.class": "authorization", "brewmdm.failure.surface": "session", "brewmdm.failure.step": "freshness", "brewmdm.failure.reason": string(obs.CauseSessionFreshnessInputInvalid)},
	} {
		response, records, span := harness.serve(path)
		access := recordsNamed(records, "brewmdm.http.request.completed")
		if len(access) != 1 {
			t.Fatalf("%s access records = %d", path, len(access))
		}
		for key, value := range want {
			if access[0][key] != value {
				t.Errorf("%s access log %s = %#v, want %q", path, key, access[0][key], value)
			}
			if span[attribute.Key(key)] != value {
				t.Errorf("%s server span %s = %q, want %q", path, key, span[attribute.Key(key)], value)
			}
		}
		bare, _, _ := harness.serve("/bare-" + want["brewmdm.failure.class"])
		if normalizedResponse(t, response) != normalizedResponse(t, bare) {
			t.Errorf("%s response differs from the bare sentinel's:\n%s\n---\n%s", path, normalizedResponse(t, response), normalizedResponse(t, bare))
		}
	}
	if err := gateErr(context.Background()); !errors.Is(err, auth.ErrSessionUnavailable) || err.Error() != auth.ErrSessionUnavailable.Error() {
		t.Fatalf("gate error = %v, want the public sentinel unchanged", err)
	}
}
