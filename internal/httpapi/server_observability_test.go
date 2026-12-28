package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// The default SDK records raw exceptions when End is directly deferred on a panic.
// Exercise an injected provider without provider-specific panic suppression.
func TestServerObservationPanicPrivacy(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	reader := sdkmetric.NewManualReader()
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = meters.Shutdown(context.Background()); _ = traces.Shutdown(context.Background()) })
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	secret := "panic-token-body-query-signature-sentinel"
	panicValue := &struct{ Secret string }{secret}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: maintenanceRouterReadiness{}, Logger: logger, Observe: gateway, UI: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if !trace.SpanFromContext(r.Context()).IsRecording() {
			t.Error("panic handler has no active span")
		}
		panic(panicValue)
	})})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/panic-private-path?token="+secret, strings.NewReader(secret))
	request.Header.Set("Mdm-Signature", secret)
	request.Header.Set("X-Request-ID", secret)
	func() {
		defer func() {
			if got := recover(); got != panicValue {
				t.Errorf("panic identity changed: %T", got)
			}
		}()
		router.ServeHTTP(httptest.NewRecorder(), request)
		t.Error("panic swallowed")
	}()
	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("ended spans=%d, want one", len(spans))
	}
	span := spans[0]
	if span.SpanKind() != trace.SpanKindServer || span.Status().Code != codes.Error || span.Status().Description != "" {
		t.Errorf("panic span kind/status=%v %v", span.SpanKind(), span.Status())
	}
	attrs := map[string]string{}
	for _, a := range span.Attributes() {
		attrs[string(a.Key)] = a.Value.String()
	}
	if attrs["http.response.status_code"] != "500" || attrs["error.type"] != "unexpected" {
		t.Errorf("panic classification=%v", attrs)
	}
	payload, err := json.Marshal(struct {
		Attributes []attribute.KeyValue
		Events     []sdktrace.Event
		Status     sdktrace.Status
	}{span.Attributes(), span.Events(), span.Status()})
	if err != nil {
		t.Fatal(err)
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &metrics); err != nil {
		t.Fatal(err)
	}
	metricJSON, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{secret, "panic-private-path"} {
		if bytes.Contains(payload, []byte(raw)) || bytes.Contains(metricJSON, []byte(raw)) || strings.Contains(logs.String(), raw) {
			t.Errorf("raw panic/request value reached span event/attribute/status, metric or log: %q", raw)
		}
	}
	if len(span.Events()) != 0 {
		t.Errorf("panic produced %d unapproved span events", len(span.Events()))
	}
}

func TestServerObservationMountedRoutesAndPrivacy(t *testing.T) {
	previous := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	t.Cleanup(func() { otel.SetTextMapPropagator(previous) })
	remote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}, TraceFlags: trace.FlagsSampled, Remote: true})
	reader := sdkmetric.NewManualReader()
	meters := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	recorder := tracetest.NewSpanRecorder()
	traces := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = meters.Shutdown(context.Background()); _ = traces.Shutdown(context.Background()) })
	gateway, err := obs.NewGatewayWithProviders(slog.New(slog.NewJSONHandler(io.Discard, nil)), obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, meters, traces)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	router.Use(RequestLoggingMiddleware(nil))
	var vocabulary obs.RouteVocabulary
	router.Use(observabilityMiddleware(gateway, &vocabulary))
	handler := func(w http.ResponseWriter, r *http.Request) {
		if baggage.FromContext(r.Context()).Len() != 0 {
			t.Error("inbound baggage reached handler")
		}
		parent := trace.SpanFromContext(r.Context())
		if !parent.IsRecording() {
			t.Error("handler has no active server span")
		}
		_, child := traces.Tracer("test").Start(r.Context(), "child")
		child.End()
		time.Sleep(time.Millisecond)
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	patterns := []string{
		string(obs.RouteAgentEndpointUpdateStages), string(obs.RouteOwnerOperationCampaigns), string(obs.RouteOwnerOperationCampaign), string(obs.RouteOwnerOperationCampaignPromote), string(obs.RouteOwnerOperationCampaignCancel), string(obs.RouteOwnerOperationCampaignStopRemaining),
		string(obs.RouteDeviceGroups), string(obs.RouteDeviceGroup), string(obs.RouteDeviceGroupRevisions), string(obs.RouteDeviceGroupRevision), string(obs.RouteDeviceCustodians), string(obs.RouteDeviceDetails), string(obs.RouteDeviceAttachments), string(obs.RouteDeviceAttachment), string(obs.RouteDeviceAttachmentContent), string(obs.RouteDeviceDetailsExport), string(obs.RouteDeviceDetailsImportPreview), string(obs.RouteDeviceDetailsImport), string(obs.RouteDeviceTags), string(obs.RouteDirectoryUserSearch), string(obs.RouteDirectoryUser), string(obs.RouteDeviceNotes), string(obs.RouteDeviceNoteSearch), string(obs.RouteDeviceNoteSupersede), string(obs.RouteDeviceNoteRedact), string(obs.RouteOperationSchedules), string(obs.RouteOperationSchedule), string(obs.RouteOperationScheduleCancel),
		"/mdm/v1/ade/enroll", "/mdm/v1/checkin", "/mdm/v1/connect", "/mdm/v1/scep", "/MDMServiceConfig", "/mdm/v1/applications/{manifestId}/manifest",
		"/newly-mounted/{id}", string(obs.RouteOIDCCallback), string(obs.RouteMagicLinkConfirmation),
	}
	// Only protocol mounts restrict methods; the manifest uses the generic handler.
	isProtocolMount := func(pattern string) bool {
		return (strings.HasPrefix(pattern, "/mdm/v1/") && !strings.Contains(pattern, "{manifestId}")) || pattern == "/MDMServiceConfig"
	}
	for _, pattern := range patterns {
		if isProtocolMount(pattern) {
			continue
		}
		router.HandleFunc(pattern, handler)
	}
	protocolHandler := http.HandlerFunc(handler)
	if err := MountMDMRoutes(router, MDMRoutesConfig{ADE: protocolHandler, CheckIn: protocolHandler, Connect: protocolHandler, Discovery: protocolHandler, SCEP: protocolHandler}); err != nil {
		t.Fatal(err)
	}
	// Exercise chi's nested route joining as well as flat mounts.
	router.Route("/nested", func(r chi.Router) { r.Get("/{id}", handler) })
	patterns = append(patterns, "/nested/{id}")
	vocabulary, err = mountedRouteVocabulary(router)
	if err != nil {
		t.Fatal(err)
	}
	methods := []string{http.MethodGet, http.MethodPatch, http.MethodHead, http.MethodOptions}
	secrets := []string{"query-secret", "header-secret", "body-secret", "raw-path-secret"}
	index := 0
	seen := map[string]bool{}
	if err := chi.Walk(router, func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		// One request per mounted template, using a supported method.
		if seen[pattern] {
			return nil
		}
		seen[pattern] = true
		path := pattern
		for _, key := range []string{"operationId", "campaignId", "groupId", "revision", "deviceId", "noteId", "scheduleId", "manifestId", "id"} {
			path = strings.ReplaceAll(path, "{"+key+"}", secrets[3])
		}
		m := methods[index%len(methods)]
		if pattern == "/nested/{id}" || isProtocolMount(pattern) {
			m = method
		}
		request := httptest.NewRequest(m, path+"?code="+secrets[0]+"&state="+secrets[0]+"&token="+secrets[0], strings.NewReader(secrets[2]))
		request.Header.Set("Mdm-Signature", secrets[1])
		request.Header.Set("Authorization", secrets[1])
		request.Header.Set("X-Request-ID", secrets[1])
		request.Header.Set("baggage", "synthetic=untrusted")
		propagation.TraceContext{}.Inject(trace.ContextWithRemoteSpanContext(request.Context(), remote), propagation.HeaderCarrier(request.Header))
		response := httptest.NewRecorder()
		before := len(recorder.Ended())
		router.ServeHTTP(response, request)
		spans := recorder.Ended()[before:]
		if len(spans) != 2 {
			t.Errorf("%s: spans=%d, want child and server", pattern, len(spans))
			index++
			return nil
		}
		child, server := spans[0], spans[1]
		if server.SpanKind() != trace.SpanKindServer || server.Name() != m+" "+pattern {
			t.Errorf("%s: kind/name=%v %q", pattern, server.SpanKind(), server.Name())
		}
		if server.Status().Code != codes.Error || !server.StartTime().Before(child.StartTime()) || !child.EndTime().Before(server.EndTime()) || server.EndTime().Sub(server.StartTime()) < time.Millisecond {
			t.Errorf("%s: server lifecycle/status incorrect", pattern)
		}
		links := server.Links()
		if child.Parent().SpanID() != server.SpanContext().SpanID() || server.Parent().SpanID() != remote.SpanID() || !server.Parent().IsRemote() || server.SpanContext().TraceID() != remote.TraceID() || len(links) != 0 {
			t.Errorf("%s: server span does not continue the inbound trace", pattern)
		}
		attrs := map[string]string{}
		for _, a := range server.Attributes() {
			attrs[string(a.Key)] = a.Value.String()
			for _, secret := range secrets {
				if strings.Contains(a.Value.String(), secret) {
					t.Errorf("span leaked %q", secret)
				}
			}
		}
		if attrs["http.route"] != pattern || attrs["http.request.id"] != response.Header().Get("X-Request-ID") || attrs["http.request.id"] == "" {
			t.Errorf("%s: attributes=%v", pattern, attrs)
		}
		index++
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	unknown := httptest.NewRecorder()
	router.ServeHTTP(unknown, httptest.NewRequest("ATTACKER-METHOD", "/newly-mounted/raw-path-secret?token=query-secret", nil))
	spans := recorder.Ended()
	last := spans[len(spans)-1]
	if last.Parent().IsValid() || len(last.Links()) != 0 {
		t.Error("request without trace headers acquired a parent or link")
	}
	if unknown.Code != http.StatusMethodNotAllowed || last.Name() != "_OTHER" || last.SpanKind() != trace.SpanKindServer || last.Status().Code != codes.Unset {
		t.Errorf("unknown method: status=%d name=%q kind=%v", unknown.Code, last.Name(), last.SpanKind())
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &metrics); err != nil {
		t.Fatal(err)
	}
	var count uint64
	foundOther := false
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "http.server.request.duration" {
				continue
			}
			if metric.Unit != "s" {
				t.Errorf("histogram unit=%q", metric.Unit)
			}
			histogram, ok := metric.Data.(metricdata.Histogram[float64])
			if !ok {
				t.Fatalf("duration data=%T", metric.Data)
			}
			for _, point := range histogram.DataPoints {
				if len(point.Bounds) == 0 || point.Bounds[0] >= 1 {
					t.Errorf("latency histogram lacks sub-second buckets: %v", point.Bounds)
				}
				count += point.Count
				if point.Sum <= 0 {
					t.Error("duration is not positive")
				}
				for _, a := range point.Attributes.ToSlice() {
					switch string(a.Key) {
					case "http.request.method", "http.route", "http.response.status_code", "error.type":
					default:
						t.Errorf("unexpected metric attribute %s", a.Key)
					}
					for _, secret := range secrets {
						if strings.Contains(a.Value.String(), secret) {
							t.Errorf("metric leaked %q", secret)
						}
					}
				}
				method, _ := point.Attributes.Value(attribute.Key("http.request.method"))
				if method.AsString() == "ATTACKER-METHOD" {
					t.Error("unbounded method")
				}
				if method.AsString() == "_OTHER" {
					foundOther = true
					status, _ := point.Attributes.Value(attribute.Key("http.response.status_code"))
					if status.AsInt64() != http.StatusMethodNotAllowed {
						t.Errorf("unknown method status=%v", status)
					}
				}
			}
		}
	}
	if !foundOther {
		t.Error("unknown method has no _OTHER histogram sample")
	}
	if count != uint64(len(patterns)+1) {
		t.Errorf("duration samples=%d, want %d", count, len(patterns)+1)
	}
}

func TestServerObservationContinuesInboundTraceButNotItsSamplingDecision(t *testing.T) {
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(endpoint.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint.URL+"/v1/traces")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", endpoint.URL+"/v1/metrics")
	telemetry, err := obs.NewTelemetry(obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo})
	if err != nil {
		t.Fatal(err)
	}
	recorder := tracetest.NewSpanRecorder()
	telemetry.TracerProvider.RegisterSpanProcessor(recorder)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = telemetry.Shutdown(ctx)
	})
	gateway, err := obs.NewGatewayWithProviders(slog.New(slog.NewJSONHandler(io.Discard, nil)), obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, telemetry.MeterProvider, telemetry.TracerProvider)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: maintenanceRouterReadiness{}, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	remote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}, Remote: true})
	request := httptest.NewRequest(http.MethodGet, "/api/v1/system/info", nil)
	propagation.TraceContext{}.Inject(trace.ContextWithRemoteSpanContext(request.Context(), remote), propagation.HeaderCarrier(request.Header))
	request.Header.Set("tracestate", "inbound=untrusted")
	router.ServeHTTP(httptest.NewRecorder(), request)
	spans := recorder.Ended()
	if len(spans) != 1 {
		t.Fatalf("ended spans=%d, want one", len(spans))
	}
	// The inbound flags are unsampled: the local default ratio still keeps
	// the span, in the inbound trace, under the inbound span.
	if !spans[0].SpanContext().IsSampled() {
		t.Fatal("inbound unsampled flag decided sampling")
	}
	if spans[0].SpanContext().TraceID() != remote.TraceID() || spans[0].Parent().SpanID() != remote.SpanID() || len(spans[0].Links()) != 0 {
		t.Fatal("server span did not continue the inbound trace")
	}
	// Inbound tracestate is caller text: it is not stored on exported spans.
	if spans[0].SpanContext().TraceState().Len() != 0 || spans[0].Parent().TraceState().Len() != 0 {
		t.Fatalf("inbound tracestate kept: %q", spans[0].SpanContext().TraceState().String())
	}
}

func TestServerObservationProductionRouterAndProbeSampling(t *testing.T) {
	// Exercise the real Telemetry sampler against local OTLP process edges.
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(endpoint.Close)
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", endpoint.URL+"/v1/traces")
	t.Setenv("OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", endpoint.URL+"/v1/metrics")
	telemetry, err := obs.NewTelemetry(obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo})
	if err != nil {
		t.Fatal(err)
	}
	recorder := tracetest.NewSpanRecorder()
	telemetry.TracerProvider.RegisterSpanProcessor(recorder)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = telemetry.Shutdown(ctx)
	})
	gateway, err := obs.NewGatewayWithProviders(slog.New(slog.NewJSONHandler(io.Discard, nil)), obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, telemetry.MeterProvider, telemetry.TracerProvider)
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: maintenanceRouterReadiness{}, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/healthz", "/readyz", "/readyz/database", "/api/v1/system/info"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		// A sampled inbound traceparent must not override the drop-probes policy.
		parent := trace.NewSpanContext(trace.SpanContextConfig{TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}, TraceFlags: trace.FlagsSampled, Remote: true})
		propagation.TraceContext{}.Inject(trace.ContextWithRemoteSpanContext(request.Context(), parent), propagation.HeaderCarrier(request.Header))
		router.ServeHTTP(httptest.NewRecorder(), request)
	}
	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Name() != "GET /api/v1/system/info" || spans[0].SpanKind() != trace.SpanKindServer || spans[0].Status().Code != codes.Unset {
		t.Fatalf("probe/operational spans=%v", spans)
	}
}
