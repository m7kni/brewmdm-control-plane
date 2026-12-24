package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

type spanMetadataSessions struct {
	httpapi.OwnerEnrollmentSessions
}
type spanMetadataService struct {
	httpapi.ExternalDeviceMetadataReadService
}

func TestHTTPServerFinalCompositionObservation(t *testing.T) {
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
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "test", Ready: readyStub{}, Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	router, err = httpapi.ComposeExternalDeviceMetadataRoutes(router, httpapi.ExternalDeviceMetadataRoutesConfig{Sessions: spanMetadataSessions{}, Service: spanMetadataService{}, ExpectedOrigin: "https://console.example.test", ResponseBytes: 4096})
	if err != nil {
		t.Fatal(err)
	}
	// A future outer addition must require no telemetry registry edit.
	outer := chi.NewRouter()
	outer.Get("/future-outer/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !trace.SpanFromContext(r.Context()).IsRecording() {
			t.Error("future outer handler has no active span")
		}
		if _, err := uuid.Parse(httpapi.RequestID(r.Context())); err != nil {
			t.Error("handler has no server UUID")
		}
		w.WriteHeader(http.StatusNoContent)
	})
	outer.Mount("/", router)
	server, err := newHTTPServer(config.Config{MDM: &config.MDMConfig{DeviceOrigin: "https://devices.example.test"}}, "", outer, httpapi.DeviceHostGateObservability{Logger: logger, Observe: gateway}, nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ host, path, route string }{
		{"console.example.test", "/api/v1/external-device-metadata/providers", "/api/v1/external-device-metadata/providers"},
		{"console.example.test", "/api/v1/external-device-metadata/providers/path-sentinel/devices", "/api/v1/external-device-metadata/providers/{providerConfigurationId}/devices"},
		{"console.example.test", "/api/v1/external-device-metadata/providers/path-sentinel/uncorrelated/endpoints", "/api/v1/external-device-metadata/providers/{providerConfigurationId}/uncorrelated/endpoints"},
		{"console.example.test", "/api/v1/devices/path-sentinel/external-device-metadata", "/api/v1/devices/{deviceId}/external-device-metadata"},
		{"console.example.test", "/api/v1/system/info", "/api/v1/system/info"},
		{"console.example.test", "/future-outer/path-sentinel", "/future-outer/{id}"},
		{"devices.example.test", "/future-outer/path-sentinel", "/device-host-refused"},
	}
	for _, c := range cases {
		before := len(recorder.Ended())
		req := httptest.NewRequest(http.MethodGet, "https://"+c.host+c.path+"?token=query-sentinel", strings.NewReader("body-sentinel"))
		req.Header.Set("X-Request-ID", "header-sentinel")
		req.Header.Set("Mdm-Signature", "header-sentinel")
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, req)
		spans := recorder.Ended()[before:]
		if len(spans) != 1 {
			t.Errorf("%s: spans=%d, want exactly one", c.path, len(spans))
			continue
		}
		span := spans[0]
		if span.Name() != "GET "+c.route || span.SpanKind() != trace.SpanKindServer {
			t.Errorf("%s: name/kind=%q %v", c.path, span.Name(), span.SpanKind())
		}
		attrs := map[string]string{}
		for _, a := range span.Attributes() {
			attrs[string(a.Key)] = a.Value.String()
		}
		if _, err := uuid.Parse(attrs["http.request.id"]); err != nil || attrs["http.request.id"] != response.Header().Get("X-Request-ID") {
			t.Errorf("%s: request ID is not server UUID", c.path)
		}
		payload, err := json.Marshal(struct {
			Attrs  []attribute.KeyValue
			Events []sdktrace.Event
			Status sdktrace.Status
		}{span.Attributes(), span.Events(), span.Status()})
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{"query-sentinel", "body-sentinel", "header-sentinel", "path-sentinel"} {
			if bytes.Contains(payload, []byte(raw)) {
				t.Errorf("span leaked %q", raw)
			}
		}
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &metrics); err != nil {
		t.Fatal(err)
	}
	var count uint64
	for _, scope := range metrics.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == "http.server.request.duration" {
				for _, p := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					count += p.Count
					for _, a := range p.Attributes.ToSlice() {
						switch string(a.Key) {
						case "http.request.method", "http.route", "http.response.status_code", "error.type":
						default:
							t.Errorf("unbounded metric key %s", a.Key)
						}
					}
				}
			}
		}
	}
	if count != uint64(len(cases)) {
		t.Errorf("histogram count=%d want %d", count, len(cases))
	}
	payload, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"query-sentinel", "body-sentinel", "header-sentinel", "path-sentinel"} {
		if bytes.Contains(payload, []byte(raw)) || strings.Contains(logs.String(), raw) {
			t.Errorf("metric/log leaked %q", raw)
		}
	}
}

func TestHTTPServerRefusesConsoleOnDeviceHost(t *testing.T) {
	const consoleBody = "console reached"
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil))
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	gateway, err := obs.NewGatewayWithProviders(logger, obs.Resource{ReleaseVersion: "test", DeploymentEnvironment: obs.EnvironmentTest, RuntimeName: obs.RuntimeGo}, provider, noop.NewTracerProvider())
	if err != nil {
		t.Fatal(err)
	}
	// Leave router telemetry unset: final assembly must observe both ordinary
	// requests and refusals with the explicitly supplied server boundary.
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "test",
		Ready:          readyStub{},
		UI: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(consoleBody))
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	// Exercise the Handler assigned to the production http.Server, not a
	// separately wrapped test router. Removing its gate must expose the UI.
	server, err := newHTTPServer(config.Config{
		PublicOrigin: "https://console.example.test",
		MDM:          &config.MDMConfig{DeviceOrigin: "https://devices.example.test"},
	}, "", router, httpapi.DeviceHostGateObservability{Logger: logger, Observe: gateway}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"console.example.test", "devices.example.test"} {
		t.Run(host, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "https://"+host+"/console/devices", nil)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "navigate")
			response := httptest.NewRecorder()
			server.Handler.ServeHTTP(response, request)
			if host == "console.example.test" {
				if response.Code != http.StatusOK || response.Body.String() != consoleBody {
					t.Fatalf("public console = %d %q, want reachable UI", response.Code, response.Body.String())
				}
				return
			}
			if response.Code != http.StatusNotFound {
				t.Errorf("device-host console = %d, want 404", response.Code)
			}
			if response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("device-host Cache-Control = %q, want no-store", response.Header().Get("Cache-Control"))
			}
			if strings.Contains(response.Body.String(), consoleBody) {
				t.Error("device-host request reached the console")
			}
		})
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		request := httptest.NewRequest(method, "https://devices.example.test/api/v1/owner/secret-path?token=secret-query", nil)
		response := httptest.NewRecorder()
		server.Handler.ServeHTTP(response, request)
		if response.Code != http.StatusNotFound || response.Header().Get("Cache-Control") != "no-store" || strings.Contains(response.Body.String(), consoleBody) {
			t.Fatalf("device-host refusal = %d %q, want closed no-store response", response.Code, response.Body.String())
		}
	}
	var accessLogs, telemetryLogs, ordinaryAccessLogs, ordinaryTelemetryLogs int
	decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
	for decoder.More() {
		var entry map[string]any
		if err := decoder.Decode(&entry); err != nil {
			t.Fatal(err)
		}
		switch entry["msg"] {
		case "brewmdm.http.request.completed":
			if entry["http.response.status_code"] == float64(http.StatusOK) {
				ordinaryAccessLogs++
				continue
			}
			accessLogs++
			if entry["brewmdm.failure.reason"] != "device_host_refused" || entry["http.route"] != string(obs.RouteDeviceHostRefused) || entry["http.response.status_code"] != float64(http.StatusNotFound) {
				t.Fatalf("missing closed access attribution: %v", entry)
			}
		case "brewmdm.request.completed":
			if entry["http.response.status_code"] == float64(http.StatusOK) {
				ordinaryTelemetryLogs++
				continue
			}
			telemetryLogs++
		}
	}
	if ordinaryAccessLogs != 1 || ordinaryTelemetryLogs != 1 {
		t.Fatalf("ordinary request logs: access=%d telemetry=%d, want one each", ordinaryAccessLogs, ordinaryTelemetryLogs)
	}
	if accessLogs != 3 || telemetryLogs != 3 {
		t.Fatalf("server refusal logs: access=%d telemetry=%d, want 3 each; %s", accessLogs, telemetryLogs, &output)
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &metrics); err != nil {
		t.Fatal(err)
	}
	var count, ordinaryCount int64
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "brewmdm.http.server.requests" {
				continue
			}
			for _, point := range metric.Data.(metricdata.Sum[int64]).DataPoints {
				route, _ := point.Attributes.Value(attribute.Key("http.route"))
				status, _ := point.Attributes.Value(attribute.Key("http.response.status_code"))
				if status.AsInt64() == http.StatusOK && route.AsString() == "" {
					ordinaryCount += point.Value
					continue
				}
				if route.AsString() != string(obs.RouteDeviceHostRefused) || status.AsInt64() != http.StatusNotFound {
					t.Fatalf("counter has non-refusal attribution: %v", point.Attributes)
				}
				count += point.Value
			}
		}
	}
	if count != 3 || ordinaryCount != 1 {
		t.Fatalf("server counters: refusal=%d ordinary=%d, want 3 and 1", count, ordinaryCount)
	}
	telemetry, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"https://", "devices.example.test", "console.example.test", "/console/devices", "secret-path", "secret-query", "token="} {
		if strings.Contains(output.String(), raw) || bytes.Contains(telemetry, []byte(raw)) {
			t.Fatalf("raw URL/host/query reached telemetry: %q", raw)
		}
	}
}
