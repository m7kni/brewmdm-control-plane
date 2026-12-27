package obs

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	metricnoop "go.opentelemetry.io/otel/metric/noop"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	tracenoop "go.opentelemetry.io/otel/trace/noop"
	logspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	metricspb "go.opentelemetry.io/proto/otlp/collector/metrics/v1"
	tracespb "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

func TestTelemetrySignalsUnavailableConfiguredTraceEndpointOnceWithoutFailingStartup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/traces" {
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	var logs strings.Builder
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	telemetry, err := NewTelemetry(Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}, logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	defer func() {
		if err := telemetry.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	if strings.Count(logs.String(), "OTLP trace startup export unavailable") != 1 {
		t.Fatalf("startup signal = %s", logs.String())
	}
	if !strings.Contains(logs.String(), "error.type=unavailable") || !strings.Contains(logs.String(), "error.subsystem=otlp-traces") {
		t.Fatalf("unbounded startup signal: %s", logs.String())
	}
	if strings.Contains(logs.String(), server.URL) {
		t.Fatal("endpoint disclosed")
	}
}

// The start-up probe is not a sampled workload trace: a ratio below one must
// not let the sampler drop it and hide an unavailable endpoint.
func TestTelemetrySignalsUnavailableConfiguredTraceEndpointUnderEveryRatio(t *testing.T) {
	zero, half := 0.0, 0.5
	for _, candidate := range []struct {
		name  string
		ratio *float64
	}{{"zero", &zero}, {"half", &half}} {
		t.Run(candidate.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/traces" {
					w.WriteHeader(http.StatusBadRequest)
				}
			}))
			defer server.Close()
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
			var logs strings.Builder
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			// A half ratio keeps a root only below the bound, so repeat until a
			// fresh random trace id would have been dropped at least once.
			for attempt := 0; attempt < 16; attempt++ {
				logs.Reset()
				telemetry, err := NewTelemetry(Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo, TraceSampleRatio: candidate.ratio}, logger)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				_ = telemetry.Shutdown(ctx)
				cancel()
				if strings.Count(logs.String(), "OTLP trace startup export unavailable") != 1 {
					t.Fatalf("attempt %d: startup signal = %s", attempt, logs.String())
				}
			}
		})
	}
}

func TestRouteAwareSamplerKeepsTheStartupProbeUnderEveryRatio(t *testing.T) {
	high := trace.TraceID{8: 0xff, 9: 0xff, 10: 0xff, 11: 0xff, 12: 0xff, 13: 0xff, 14: 0xff, 15: 0xff}
	zero := 0.0
	parameters := sampleParameters(trace.SpanContext{}, high, "")
	parameters.Attributes = []attribute.KeyValue{startupProbeAttribute}
	if got := newRouteAwareSampler(&zero).ShouldSample(parameters).Decision; got != sdktrace.RecordAndSample {
		t.Fatalf("startup probe at ratio zero: got %v, want RecordAndSample", got)
	}
	// A request cannot borrow the exemption for a health probe path.
	parameters.Attributes = append(parameters.Attributes, attribute.String("url.path", "/healthz"))
	if got := newRouteAwareSampler(&zero).ShouldSample(parameters).Decision; got != sdktrace.Drop {
		t.Fatalf("probe path with the startup attribute: got %v, want Drop", got)
	}
}

// This crosses the real HTTP exporters, SDKs, global APIs and slog bridge. No
// in-memory exporter can accidentally hide broken runtime transport wiring.
func TestTelemetryExportsMetricsAndTracesAsCompressedOTLPHTTP(t *testing.T) {
	var mu sync.Mutex
	bodies := map[string][][]byte{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Encoding") != "gzip" || r.Header.Get("Content-Type") != "application/x-protobuf" || r.Header.Get("X-Test-Header") != "synthetic" {
			t.Error("incorrect OTLP request metadata")
			w.WriteHeader(400)
			return
		}
		reader, err := gzip.NewReader(r.Body)
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		body, err := io.ReadAll(reader)
		_ = reader.Close()
		if err != nil {
			t.Error(err)
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		bodies[r.URL.Path] = append(bodies[r.URL.Path], body)
		mu.Unlock()
	}))
	defer server.Close()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", server.URL)
	t.Setenv("OTEL_EXPORTER_OTLP_HEADERS", "X-Test-Header=synthetic")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "service.name=brewmdm-control-plane,service.version=%74est-version,deployment.environment.name=test,runtime.name=go,brewmdm.schema.version=1")
	t.Setenv("OTEL_SERVICE_NAME", "brewmdm-control-plane-test")
	logger := NewLogger(slog.LevelInfo) // before provider construction, as in main
	telemetry, err := NewTelemetry(Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}, logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	carrier := propagation.MapCarrier{"traceparent": "00-0102030405060708090a0b0c0d0e0f10-0102030405060708-01", "baggage": "synthetic=present"}
	parent := otel.GetTextMapPropagator().Extract(ctx, carrier)
	ctx, span := otel.Tracer("telemetry-test").Start(parent, "telemetry-test")
	spanContext := span.SpanContext()
	slog.Default().InfoContext(ctx, "correlated synthetic record")
	counter, err := otel.Meter("telemetry-test").Int64Counter("brewmdm.test.requests")
	if err != nil {
		t.Fatal(err)
	}
	counter.Add(ctx, 1)
	gateway, err := NewGatewayWithProviders(logger, telemetry.GatewayResource(), telemetry.MeterProvider, telemetry.TracerProvider)
	if err != nil {
		t.Fatal(err)
	}
	gateway.RequestCompleted(context.Background(), RequestEvent{Method: MethodGet, Route: RouteHealth, StatusCode: 200})
	span.End()
	// Shutdown, not ForceFlush, must deliver the final log batch and all signals.
	if err := telemetry.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	// The runtime package registers collection callbacks, not an independent
	// worker/stop handle. Provider shutdown must stop its reader/export pipeline.
	mu.Lock()
	metricRequestsAtShutdown := len(bodies["/v1/metrics"])
	mu.Unlock()
	counter.Add(ctx, 1) // late measurements must not reopen the stopped pipeline
	if err := telemetry.MeterProvider.ForceFlush(ctx); !errors.Is(err, sdkmetric.ErrReaderShutdown) {
		t.Fatalf("post-shutdown flush = %v, want reader shutdown", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies["/v1/metrics"]) != metricRequestsAtShutdown {
		t.Fatal("metric pipeline exported after shutdown")
	}
	foundLog, foundSpan, foundMetric, foundRuntime, foundGateway, foundRequests := false, false, false, false, false, false
	var instanceID string
	checkResource := func(res *resourcepb.Resource) {
		t.Helper()
		id := assertTelemetryResource(t, res, "brewmdm-control-plane-test")
		if instanceID != "" && instanceID != id {
			t.Fatal("signals do not share one runtime instance ID")
		}
		instanceID = id
	}
	for _, body := range bodies["/v1/logs"] {
		var request logspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(body, &request); err != nil {
			t.Fatal(err)
		}
		for _, resource := range request.ResourceLogs {
			checkResource(resource.Resource)
			for _, scope := range resource.ScopeLogs {
				for _, record := range scope.LogRecords {
					if record.Body.GetStringValue() == "brewmdm.request.completed" {
						foundGateway = true
						if telemetryAttributes(record.Attributes)["service.name"].GetStringValue() != "brewmdm-control-plane-test" {
							t.Fatal("gateway record contradicts resolved service identity")
						}
					}
					if record.Body.GetStringValue() != "correlated synthetic record" {
						continue
					}
					foundLog = true
					traceID, spanID := spanContext.TraceID(), spanContext.SpanID()
					if !bytes.Equal(record.TraceId, traceID[:]) || !bytes.Equal(record.SpanId, spanID[:]) || !spanContext.IsValid() || traceID.String() != "0102030405060708090a0b0c0d0e0f10" {
						t.Fatalf("log lost active span correlation: %v", record)
					}
				}
			}
		}
	}
	for _, body := range bodies["/v1/traces"] {
		var request tracespb.ExportTraceServiceRequest
		if err := proto.Unmarshal(body, &request); err != nil {
			t.Fatal(err)
		}
		for _, r := range request.ResourceSpans {
			checkResource(r.Resource)
			for _, scope := range r.ScopeSpans {
				for _, s := range scope.Spans {
					if s.Name == "telemetry-test" {
						foundSpan = true
					}
				}
			}
		}
	}
	for _, body := range bodies["/v1/metrics"] {
		var request metricspb.ExportMetricsServiceRequest
		if err := proto.Unmarshal(body, &request); err != nil {
			t.Fatal(err)
		}
		for _, r := range request.ResourceMetrics {
			checkResource(r.Resource)
			for _, scope := range r.ScopeMetrics {
				for _, m := range scope.Metrics {
					if m.Name == "brewmdm.http.server.requests" && m.Unit == "{request}" && len(m.GetSum().DataPoints) == 1 && m.GetSum().DataPoints[0].GetAsInt() == 1 {
						foundRequests = true
					}
					if scope.GetScope().GetName() == "go.opentelemetry.io/contrib/instrumentation/runtime" && m.Name == "go.goroutine.count" && m.Unit == "{goroutine}" && !m.GetSum().GetIsMonotonic() && len(m.GetSum().GetDataPoints()) == 1 && m.GetSum().DataPoints[0].GetAsInt() > 0 {
						foundRuntime = true
					}
					if m.Name == "brewmdm.test.requests" && len(m.GetSum().DataPoints) == 1 && m.GetSum().DataPoints[0].GetAsInt() == 1 {
						foundMetric = true
					}
				}
			}
		}
	}
	if !foundLog || !foundSpan || !foundMetric || !foundRuntime || !foundGateway || !foundRequests {
		t.Fatalf("OTLP delivery: logs=%v traces=%v metrics=%v runtime=%v gateway=%v requests=%v", foundLog, foundSpan, foundMetric, foundRuntime, foundGateway, foundRequests)
	}
}

func TestServingDeliveryDeferralCountersStartAtZero(t *testing.T) {
	reader := sdkmetric.NewManualReader(sdkmetric.WithTemporalitySelector(sdkmetric.CumulativeTemporalitySelector))
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	// A different global provider catches accidental use or replacement of it
	// while constructing an HTTP gateway with an explicit meter provider.
	previous := otel.GetMeterProvider()
	isolated := metricnoop.NewMeterProvider()
	otel.SetMeterProvider(&isolated)
	t.Cleanup(func() { otel.SetMeterProvider(previous) })

	assertCounts := func(want map[string]int64) {
		t.Helper()
		var data metricdata.ResourceMetrics
		if err := reader.Collect(t.Context(), &data); err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for _, scope := range data.ScopeMetrics {
			for _, instrument := range scope.Metrics {
				if instrument.Name != "brewmdm.delivery.deferred" {
					continue
				}
				sum, ok := instrument.Data.(metricdata.Sum[int64])
				if scope.Scope.Name != "brewmdm-control-plane/obs" || instrument.Unit != "" || !ok || !sum.IsMonotonic || sum.Temporality != metricdata.CumulativeTemporality {
					t.Fatalf("delivery deferrals must keep their original scope and unit and export a cumulative monotonic integer sum: %+v", instrument)
				}
				for _, point := range sum.DataPoints {
					reason, ok := point.Attributes.Value("reason")
					if !ok || reason.Type() != attribute.STRING || point.Attributes.Len() != 1 {
						t.Fatalf("delivery deferral labels = %v, want only a string reason", point.Attributes)
					}
					if _, duplicate := got[reason.AsString()]; duplicate {
						t.Fatalf("duplicate delivery deferral series for %q", reason.AsString())
					}
					got[reason.AsString()] = point.Value
				}
			}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("brewmdm.delivery.deferred counts = %v, want %v", got, want)
		}
	}

	logger := slog.New(slog.DiscardHandler)
	resource := Resource{Service: ServiceMDMAssets, ReleaseVersion: "test", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo}
	if _, err := NewGatewayWithProviders(logger, resource, provider, tracenoop.NewTracerProvider()); err != nil {
		t.Fatal(err)
	}
	assertCounts(nil) // the assets sidecar never serves queued delivery

	resource.Service = ServiceControlPlane
	if _, err := NewGatewayWithProviders(logger, resource, provider, tracenoop.NewTracerProvider()); err != nil {
		t.Fatal(err)
	}
	if otel.GetMeterProvider() != &isolated {
		t.Fatal("explicit gateway registration replaced the global provider")
	}
	zero := map[string]int64{"busy": 0, "timeout": 0, "unavailable": 0}
	assertCounts(zero)
	assertCounts(zero) // the next export is still a sample, not missing data

	otel.SetMeterProvider(provider) // serving telemetry publishes the same provider globally
	if !RecordDeliveryDeferred(t.Context(), DeliveryDeferredTimeout) {
		t.Fatal("timeout deferral was not recorded")
	}
	if RecordDeliveryDeferred(t.Context(), DeliveryDeferralReason("unknown")) {
		t.Fatal("invalid deferral reason was recorded")
	}
	assertCounts(map[string]int64{"busy": 0, "timeout": 1, "unavailable": 0})
}

func TestRegisteredPropagatorCarriesNoBaggage(t *testing.T) {
	previous := otel.GetTextMapPropagator()
	t.Cleanup(func() { otel.SetTextMapPropagator(previous) })
	telemetry := &Telemetry{TracerProvider: sdktrace.NewTracerProvider(), MeterProvider: sdkmetric.NewMeterProvider()}
	telemetry.RegisterGlobals(slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = telemetry.Shutdown(context.Background()) })
	fields := otel.GetTextMapPropagator().Fields()
	if !slices.Contains(fields, "traceparent") || slices.Contains(fields, "baggage") {
		t.Fatalf("propagator fields=%v", fields)
	}
}

func TestRouteAwareSamplerDropsOnlyHealthProbeRoutes(t *testing.T) {
	sampler := routeAwareSampler{}
	for _, candidate := range []struct {
		route string
		want  sdktrace.SamplingDecision
	}{
		{"/healthz", sdktrace.Drop}, {"/readyz", sdktrace.Drop}, {"/readyz/database", sdktrace.Drop}, {"/api/v1/maintenance/health", sdktrace.RecordAndSample}, {"", sdktrace.RecordAndSample},
	} {
		attrs := []attribute.KeyValue{}
		if candidate.route != "" {
			attrs = append(attrs, attribute.String("url.path", candidate.route))
		}
		if got := sampler.ShouldSample(sdktrace.SamplingParameters{Attributes: attrs}).Decision; got != candidate.want {
			t.Errorf("route %q: got %v want %v", candidate.route, got, candidate.want)
		}
	}
}

func sampleParameters(parent trace.SpanContext, traceID trace.TraceID, path string) sdktrace.SamplingParameters {
	parameters := sdktrace.SamplingParameters{ParentContext: context.Background(), TraceID: traceID, Name: "span"}
	if parent.IsValid() {
		parameters.ParentContext = trace.ContextWithSpanContext(context.Background(), parent)
	}
	if path != "" {
		parameters.Attributes = []attribute.KeyValue{attribute.String("url.path", path)}
	}
	return parameters
}

func TestTraceSampleRatioJudgesRootAndRemoteParentedSpans(t *testing.T) {
	// Trace ids are the only input a ratio sampler reads: the SDK compares the
	// low eight bytes, so an all-zero id is below any positive ratio and an
	// all-ones id is above every ratio under one.
	low := trace.TraceID{}
	high := trace.TraceID{8: 0xff, 9: 0xff, 10: 0xff, 11: 0xff, 12: 0xff, 13: 0xff, 14: 0xff, 15: 0xff}
	sampledRemote := trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: high, SpanID: trace.SpanID{1}, TraceFlags: trace.FlagsSampled, Remote: true,
	})
	unsampledRemote := trace.NewSpanContext(trace.SpanContextConfig{TraceID: high, SpanID: trace.SpanID{1}, Remote: true})
	unsampledLocal := trace.NewSpanContext(trace.SpanContextConfig{TraceID: high, SpanID: trace.SpanID{1}})
	one, zero, half := 1.0, 0.0, 0.5
	for _, candidate := range []struct {
		name   string
		ratio  *float64
		parent trace.SpanContext
		id     trace.TraceID
		path   string
		want   sdktrace.SamplingDecision
	}{
		{"default keeps a root", nil, trace.SpanContext{}, high, "", sdktrace.RecordAndSample},
		{"ratio one keeps a root", &one, trace.SpanContext{}, high, "", sdktrace.RecordAndSample},
		{"ratio one keeps a sampled remote parent", &one, sampledRemote, high, "", sdktrace.RecordAndSample},
		{"ratio zero drops a root", &zero, trace.SpanContext{}, low, "", sdktrace.Drop},
		// A remote parent's flags are inbound data: the ratio decides.
		{"default keeps an unsampled remote parent", nil, unsampledRemote, high, "", sdktrace.RecordAndSample},
		{"ratio zero drops a sampled remote parent", &zero, sampledRemote, low, "", sdktrace.Drop},
		{"ratio zero drops an unsampled remote parent", &zero, unsampledRemote, low, "", sdktrace.Drop},
		{"ratio one keeps an unsampled remote parent", &one, unsampledRemote, low, "", sdktrace.RecordAndSample},
		{"ratio one still honours an unsampled local parent", &one, unsampledLocal, low, "", sdktrace.Drop},
		{"half keeps a root under the bound", &half, trace.SpanContext{}, low, "", sdktrace.RecordAndSample},
		{"half drops a root over the bound", &half, trace.SpanContext{}, high, "", sdktrace.Drop},
		{"half drops a sampled remote parent over the bound", &half, sampledRemote, high, "", sdktrace.Drop},
		{"half keeps an unsampled remote parent under the bound", &half, unsampledRemote, low, "", sdktrace.RecordAndSample},
	} {
		if got := newRouteAwareSampler(candidate.ratio).ShouldSample(sampleParameters(candidate.parent, candidate.id, candidate.path)).Decision; got != candidate.want {
			t.Errorf("%s: got %v want %v", candidate.name, got, candidate.want)
		}
	}
	for _, ratio := range []*float64{nil, &zero, &half, &one} {
		for _, path := range []string{"/healthz", "/readyz", "/readyz/database"} {
			for _, parent := range []trace.SpanContext{{}, sampledRemote} {
				if got := newRouteAwareSampler(ratio).ShouldSample(sampleParameters(parent, low, path)).Decision; got != sdktrace.Drop {
					t.Errorf("probe %s (ratio %v, parent valid %t): got %v, want Drop", path, ratio, parent.IsValid(), got)
				}
			}
		}
	}
}

// The provider must carry the configured ratio, not only the sampler type.
func TestTelemetryProviderUsesConfiguredTraceSampleRatio(t *testing.T) {
	zero, one := 0.0, 1.0
	for _, candidate := range []struct {
		name  string
		ratio *float64
		want  bool
	}{{"default", nil, true}, {"one", &one, true}, {"zero", &zero, false}} {
		telemetry, err := newTelemetry(Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo, TraceSampleRatio: candidate.ratio}, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("%s: %v", candidate.name, err)
		}
		_, span := telemetry.TracerProvider.Tracer("ratio-test").Start(context.Background(), "root")
		sampled := span.SpanContext().IsSampled()
		span.End()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = telemetry.Shutdown(ctx)
		cancel()
		if sampled != candidate.want {
			t.Errorf("%s: root span sampled=%t, want %t", candidate.name, sampled, candidate.want)
		}
	}
}

func TestTelemetryRefusesTraceSampleRatioOutsideUnitInterval(t *testing.T) {
	negative, above, nan := -0.01, 1.01, math.NaN()
	for _, ratio := range []*float64{&negative, &above, &nan} {
		_, _, err := resolveTelemetryResource(Resource{ReleaseVersion: "test-version", DeploymentEnvironment: EnvironmentTest, RuntimeName: RuntimeGo, TraceSampleRatio: ratio})
		if !errors.Is(err, errInvalidResourceConfiguration) {
			t.Errorf("ratio %v: err=%v", *ratio, err)
		}
	}
}
