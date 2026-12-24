package obs

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"time"

	"github.com/google/uuid"
	runtimemetrics "go.opentelemetry.io/contrib/instrumentation/runtime"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

const traceStartupProbeTimeout = time.Second

// startupProbeAttribute marks the one in-process span that checks the trace
// exporter at start-up. No request or remote parent can set span attributes, so
// only this package can carry it; the sampler keeps the span at any ratio.
var startupProbeAttribute = attribute.Bool("brewmdm.startup_probe", true)

type Telemetry struct {
	MeterProvider  *sdkmetric.MeterProvider
	TracerProvider *sdktrace.TracerProvider
	LoggerProvider *sdklog.LoggerProvider
	diagnostics    *diagnosticIngress
	resource       Resource
	instanceID     uuid.UUID
}

// Preserve the construction cause for errors.Is/As without allowing its text
// (which can contain endpoint/header details) into startup diagnostics.
type telemetryInitializationError struct {
	signal string
	cause  error
}

func (e *telemetryInitializationError) Error() string {
	return "OpenTelemetry " + e.signal + " exporter initialization unavailable"
}
func (e *telemetryInitializationError) Unwrap() error { return e.cause }

// NewTelemetry constructs all three signals and publishes the process globals.
// Call once per process runtime; the optional logger is constructed first.
func NewTelemetry(config Resource, loggers ...*slog.Logger) (*Telemetry, error) {
	logger := NewLogger(slog.LevelInfo)
	if len(loggers) > 0 && loggers[0] != nil {
		logger = loggers[0]
	}
	telemetry, err := newTelemetry(config, logger)
	if err != nil {
		return nil, err
	}
	telemetry.RegisterGlobals(logger)
	telemetry.signalUnavailableConfiguredTraceEndpoint()
	return telemetry, nil
}

// newTelemetry separates construction from provider publication so the startup
// boundary can be exercised with the real asynchronous exporter workers.
func newTelemetry(config Resource, logger *slog.Logger) (*Telemetry, error) {
	// Publish the application logger and close both SDK facades and standard
	// log before constructors or workers. Provider publication below must not
	// reinstall slog's standard-log bridge.
	diagnostics := installDiagnosticIngress(logger)
	res, resolved, err := resolveTelemetryResource(config)
	if err != nil {
		return nil, err
	}
	return newTelemetryWithResource(res, resolved, diagnostics)
}

// Only the normal validated constructor and the fixed bootstrap diagnostic
// constructor below can reach this private resource-taking seam.
func newTelemetryWithResource(res *resource.Resource, resolved Resource, diagnostics *diagnosticIngress) (*Telemetry, error) {
	metricExporter, err := otlpmetrichttp.New(
		context.Background(),
		otlpmetrichttp.WithCompression(otlpmetrichttp.GzipCompression),
	)
	if err != nil {
		return nil, &telemetryInitializationError{signal: "metrics", cause: err}
	}
	traceExporter, err := otlptracehttp.New(
		context.Background(),
		otlptracehttp.WithCompression(otlptracehttp.GzipCompression),
	)
	if err != nil {
		_ = metricExporter.Shutdown(context.Background())
		return nil, &telemetryInitializationError{signal: "traces", cause: err}
	}
	logExporter, err := otlploghttp.New(context.Background(), otlploghttp.WithCompression(otlploghttp.GzipCompression))
	if err != nil {
		_ = metricExporter.Shutdown(context.Background())
		_ = traceExporter.Shutdown(context.Background())
		return nil, &telemetryInitializationError{signal: "logs", cause: err}
	}
	telemetry := &Telemetry{
		resource:       resolved,
		instanceID:     resourceInstanceID(res),
		diagnostics:    diagnostics,
		LoggerProvider: sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(sdklog.NewBatchProcessor(logExporter))),
		MeterProvider: sdkmetric.NewMeterProvider(
			sdkmetric.WithResource(res),
			sdkmetric.WithReader(sdkmetric.NewPeriodicReader(metricExporter)),
		),
		TracerProvider: sdktrace.NewTracerProvider(
			sdktrace.WithResource(res),
			sdktrace.WithSampler(newRouteAwareSampler(resolved.TraceSampleRatio)),
			sdktrace.WithBatcher(traceExporter),
		),
	}
	// Start registers SDK collection callbacks on this explicit provider; it
	// creates no independent worker and exposes no stop/unregister handle.
	// MeterProvider.Shutdown owns final collection and reader termination.
	if err := runtimemetrics.Start(runtimemetrics.WithMeterProvider(telemetry.MeterProvider)); err != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = telemetry.Shutdown(ctx)
		return nil, errors.New("OpenTelemetry runtime metric initialization unavailable")
	}
	return telemetry, nil
}

// routeAwareSampler suppresses the high-volume liveness and readiness probes
// and applies the configured root-trace ratio to everything else.
// Gateway supplies url.path only for the three exact probe paths. Check them
// before ParentBased, so even a sampled remote parent cannot enable probes.
// The zero value keeps every non-probe trace. A local parent's decision stays
// authoritative. A remote parent's sampled flag is inbound data, so a span
// under one is judged like a root: by the ratio, on its trace id.
type routeAwareSampler struct{ delegate sdktrace.Sampler }

// newRouteAwareSampler keeps every root trace when ratio is nil, the default.
// The ratio was validated by resolveTelemetryResource.
func newRouteAwareSampler(ratio *float64) routeAwareSampler {
	if ratio == nil {
		return routeAwareSampler{}
	}
	return routeAwareSampler{delegate: localDecision(sdktrace.TraceIDRatioBased(*ratio))}
}

// localDecision honours a local parent and applies root to a root span and
// to any span under a remote parent, whatever that parent's flags say.
func localDecision(root sdktrace.Sampler) sdktrace.Sampler {
	return sdktrace.ParentBased(root, sdktrace.WithRemoteParentSampled(root), sdktrace.WithRemoteParentNotSampled(root))
}

func (sampler routeAwareSampler) ShouldSample(parameters sdktrace.SamplingParameters) sdktrace.SamplingResult {
	startupProbe := false
	for _, value := range parameters.Attributes {
		if value.Key == startupProbeAttribute.Key {
			startupProbe = value.Value.AsBool()
			continue
		}
		if string(value.Key) != "url.path" {
			continue
		}
		switch value.Value.AsString() {
		case "/healthz", "/readyz", "/readyz/database":
			return sdktrace.SamplingResult{Decision: sdktrace.Drop}
		}
	}
	// The start-up export check is not workload traffic: a ratio must not hide
	// an unavailable trace endpoint.
	if startupProbe {
		return sdktrace.SamplingResult{Decision: sdktrace.RecordAndSample}
	}
	if sampler.delegate != nil {
		return sampler.delegate.ShouldSample(parameters)
	}
	return localDecision(sdktrace.AlwaysSample()).ShouldSample(parameters)
}

func (routeAwareSampler) Description() string { return "BrewMDMRouteAwareSampler" }

func (telemetry *Telemetry) signalUnavailableConfiguredTraceEndpoint() {
	if !configuredTraceEndpoint() {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), traceStartupProbeTimeout)
	defer cancel()
	_, span := telemetry.TracerProvider.Tracer("brewmdm-control-plane/startup").Start(ctx, "otlp.trace.startup", trace.WithAttributes(startupProbeAttribute))
	span.End()
	if err := telemetry.TracerProvider.ForceFlush(ctx); err != nil {
		slog.Default().Warn(
			"OTLP trace startup export unavailable",
			"error.type", "unavailable",
			"error.subsystem", "otlp-traces",
		)
	}
}

func configuredTraceEndpoint() bool {
	for _, name := range []string{
		"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
		"OTEL_EXPORTER_OTLP_ENDPOINT",
	} {
		if _, ok := os.LookupEnv(name); ok {
			return true
		}
	}
	return false
}

// RegisterGlobals is also usable with explicit readers in integration tests.
func (telemetry *Telemetry) RegisterGlobals(logger *slog.Logger) {
	if telemetry.diagnostics == nil {
		telemetry.diagnostics = installDiagnosticIngress(logger)
	}
	otel.SetTracerProvider(telemetry.TracerProvider)
	otel.SetMeterProvider(telemetry.MeterProvider)
	if telemetry.LoggerProvider != nil {
		otel.SetLoggerProvider(telemetry.LoggerProvider)
	}
	otel.SetTextMapPropagator(propagation.TraceContext{})
}

func (telemetry *Telemetry) Shutdown(ctx context.Context) error {
	if telemetry == nil {
		return nil
	}
	// Flush errors while the log provider is still alive; backend failure is not
	// durable delivery and has no alternate transport.
	metricErr := telemetry.MeterProvider.Shutdown(ctx)
	traceErr := telemetry.TracerProvider.Shutdown(ctx)
	if metricErr != nil || traceErr != nil {
		slog.Default().ErrorContext(ctx, "telemetry shutdown incomplete", "error.type", "unavailable", "error.subsystem", "telemetry")
	}
	var logErr error
	if telemetry.LoggerProvider != nil {
		logErr = telemetry.LoggerProvider.Shutdown(ctx)
	}
	return errors.Join(metricErr, traceErr, logErr)
}
