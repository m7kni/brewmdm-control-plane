package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// Walk the actual all-families production composition, not a list of test
// registrations. These are refusal/schema paths, not successful business calls;
// the manifest's dependency placeholders may panic and the boundary must still
// terminate exactly one span. No database or external service is called.
func TestServerObservationFullProductionWalk(t *testing.T) {
	t.Parallel()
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
	config := fullManifestRouterConfig(t)
	config.Logger, config.Observe = logger, gateway
	base := composeFullManifestRouter(t, config)
	router, err := ObserveHTTPRoutes(base, DeviceHostGateObservability{Logger: logger, Observe: gateway})
	if err != nil {
		t.Fatal(err)
	}
	parameters := regexp.MustCompile(`\{[^}]+\}`)
	const pathValue = "84e45a79-4319-4c77-bd58-72beec276723"
	var count uint64
	seen := map[string]bool{}
	if err := chi.Walk(router.(chi.Routes), func(method, pattern string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		// chi.Walk leaves overlapping wildcard joins for multiple root mounts;
		// HTTP matches use chi's canonical RoutePattern instead.
		patternContext := chi.NewRouteContext()
		patternContext.RoutePatterns = []string{pattern}
		pattern = patternContext.RoutePattern()
		count++
		seen[pattern] = true
		path := strings.ReplaceAll(parameters.ReplaceAllString(pattern, pathValue), "*", "path-sentinel")
		request := httptest.NewRequest(method, path+"?token=query-sentinel", strings.NewReader("body-sentinel"))
		request.Header.Set("X-Request-ID", "header-sentinel")
		request.Header.Set("Mdm-Signature", "header-sentinel")
		response := httptest.NewRecorder()
		before := len(recorder.Ended())
		func() {
			defer func() { _ = recover() }()
			router.ServeHTTP(response, request)
		}()
		spans := recorder.Ended()[before:]
		if len(spans) != 1 {
			t.Errorf("%s %s: spans=%d want exactly one", method, pattern, len(spans))
			return nil
		}
		span := spans[0]
		boundedMethod := "_OTHER"
		switch method {
		case "GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS", "CONNECT", "TRACE":
			boundedMethod = method
		}
		if span.SpanKind() != trace.SpanKindServer || span.Name() != boundedMethod+" "+pattern {
			t.Errorf("%s %s: kind/name=%v %q", method, pattern, span.SpanKind(), span.Name())
		}
		attrs := map[string]string{}
		for _, a := range span.Attributes() {
			attrs[string(a.Key)] = a.Value.String()
		}
		if attrs["http.route"] != pattern {
			t.Errorf("%s: route=%q", pattern, attrs["http.route"])
		}
		if _, err := uuid.Parse(attrs["http.request.id"]); err != nil || attrs["http.request.id"] != response.Header().Get("X-Request-ID") {
			t.Errorf("%s: request ID is not a server UUID", pattern)
		}
		payload, err := json.Marshal(struct {
			Attrs  []attribute.KeyValue
			Events []sdktrace.Event
			Status sdktrace.Status
		}{span.Attributes(), span.Events(), span.Status()})
		if err != nil {
			t.Fatal(err)
		}
		for _, raw := range []string{pathValue, "query-sentinel", "body-sentinel", "header-sentinel", "path-sentinel"} {
			if bytes.Contains(payload, []byte(raw)) {
				t.Errorf("%s: span leaked %q", pattern, raw)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Pin the previously omitted families as well as dynamically covering the walk.
	for _, pattern := range []string{string(obs.RouteAgentEndpointUpdateStages), string(obs.RouteOwnerOperationCampaigns), string(obs.RouteOwnerOperationCampaign), string(obs.RouteOwnerOperationCampaignPromote), string(obs.RouteOwnerOperationCampaignCancel), string(obs.RouteOwnerOperationCampaignStopRemaining), string(obs.RouteDeviceGroups), string(obs.RouteDeviceGroup), string(obs.RouteDeviceGroupRevisions), string(obs.RouteDeviceGroupRevision), string(obs.RouteDeviceCustodians), string(obs.RouteDeviceDetails), string(obs.RouteDeviceAttachments), string(obs.RouteDeviceAttachment), string(obs.RouteDeviceAttachmentContent), string(obs.RouteDeviceDetailsExport), string(obs.RouteDeviceDetailsImportPreview), string(obs.RouteDeviceDetailsImport), string(obs.RouteDeviceTags), string(obs.RouteDeviceNotes), string(obs.RouteDeviceNoteSearch), string(obs.RouteDeviceNoteSupersede), string(obs.RouteDeviceNoteRedact), string(obs.RouteOperationSchedules), string(obs.RouteOperationSchedule), string(obs.RouteOperationScheduleCancel), "/mdm/v1/ade/enroll", "/mdm/v1/checkin", "/mdm/v1/connect", "/mdm/v1/scep", "/MDMServiceConfig", "/mdm/v1/applications/{manifestId}/manifest", "/api/v1/external-device-metadata/providers", "/api/v1/external-device-metadata/providers/{providerConfigurationId}/devices", "/api/v1/external-device-metadata/providers/{providerConfigurationId}/uncorrelated/endpoints", "/api/v1/devices/{deviceId}/external-device-metadata"} {
		if !seen[pattern] {
			t.Errorf("required production route absent: %s", pattern)
		}
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &metrics); err != nil {
		t.Fatal(err)
	}
	var samples uint64
	for _, scope := range metrics.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name == "http.server.request.duration" {
				for _, p := range m.Data.(metricdata.Histogram[float64]).DataPoints {
					samples += p.Count
					route, _ := p.Attributes.Value(attribute.Key("http.route"))
					if !seen[route.AsString()] {
						t.Errorf("unmounted metric route %q", route.AsString())
					}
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
	if samples != count {
		t.Errorf("histogram count=%d want %d", samples, count)
	}
	payload, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{pathValue, "query-sentinel", "body-sentinel", "header-sentinel", "path-sentinel"} {
		if bytes.Contains(payload, []byte(raw)) || strings.Contains(logs.String(), raw) {
			t.Errorf("metric/log leaked %q", raw)
		}
	}
	t.Logf("exercised %d mounted method/pattern pairs (%d templates)", count, len(seen))
}
