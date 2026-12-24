package endpoint_test

import (
	"bytes"
	"context"
	"errors"
	"log"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// defaultSDKDiagnosticLogger reproduces the OpenTelemetry API's initial
// internal logger: Error-level lines through the standard library logger to
// standard error, everything verbose suppressed. The API has no getter for the
// current internal logger, so a test that replaces it must name the logger it
// restores.
func defaultSDKDiagnosticLogger() logr.Logger {
	std := log.New(os.Stderr, "", log.LstdFlags|log.Lshortfile)
	return funcr.New(func(prefix, args string) {
		_ = std.Output(0, strings.TrimSpace(prefix+" "+args))
	}, funcr.Options{})
}

// restoreDiagnosticGlobals captures every process-global that
// obs.Telemetry.RegisterGlobals (and the diagnostic ingress it installs) can
// change and restores it when the test ends: standard log writer, flags and
// prefix, the default slog logger and its standard-log bridge level, the SDK
// error handler and internal logger, the three signal providers and the
// propagator. sdkLogger is the internal SDK logger in force now.
//
// Register it before the fixture's own cleanup: cleanups run last-in
// first-out, so the fixture shuts its telemetry down first and the globals
// are restored afterwards. Tests using it must not run in parallel.
func restoreDiagnosticGlobals(t testing.TB, sdkLogger logr.Logger) {
	t.Helper()
	logWriter, logFlags, logPrefix := log.Writer(), log.Flags(), log.Prefix()
	slogDefault := slog.Default()
	// SetLogLoggerLevel is the only reader of the bridge level; put it back at
	// once.
	bridgeLevel := slog.SetLogLoggerLevel(slog.LevelInfo)
	slog.SetLogLoggerLevel(bridgeLevel)
	errorHandler := otel.GetErrorHandler()
	// The first SetErrorHandler call in a process permanently points the API's
	// initial handler at its argument. Spend that call on a handler that only
	// does what the initial one does (standard log), so the fixture's ingress
	// never becomes the initial handler's delegate.
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { log.Print(err) }))
	meterProvider, tracerProvider, loggerProvider := otel.GetMeterProvider(), otel.GetTracerProvider(), otel.GetLoggerProvider()
	propagator := otel.GetTextMapPropagator()
	t.Cleanup(func() {
		// SetDefault of a non-default handler rewrites log output and flags, so
		// restore slog first and the standard logger afterwards.
		slog.SetDefault(slogDefault)
		slog.SetLogLoggerLevel(bridgeLevel)
		log.SetOutput(logWriter)
		log.SetFlags(logFlags)
		log.SetPrefix(logPrefix)
		otel.SetErrorHandler(errorHandler)
		otel.SetLogger(sdkLogger)
		otel.SetMeterProvider(meterProvider)
		otel.SetTracerProvider(tracerProvider)
		if !sameProvider(otel.GetLoggerProvider(), loggerProvider) {
			// Re-setting the identical provider makes the API log a notice.
			otel.SetLoggerProvider(loggerProvider)
		}
		otel.SetTextMapPropagator(propagator)
	})
}

func sameProvider(a, b any) (same bool) {
	defer func() {
		if recover() != nil {
			same = false
		}
	}()
	return a == b
}

// installRefusalTelemetry registers real SDK providers with an explicit manual
// metric reader as the process globals and returns that reader. Everything it
// changes is restored when the test ends; sdkLogger is the SDK internal logger
// in force beforehand (see restoreDiagnosticGlobals).
func installRefusalTelemetry(t testing.TB, sdkLogger logr.Logger) *sdkmetric.ManualReader {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	telemetry := &obs.Telemetry{MeterProvider: sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)), TracerProvider: sdktrace.NewTracerProvider()}
	restoreDiagnosticGlobals(t, sdkLogger)
	telemetry.RegisterGlobals(obs.NewLogger(slog.LevelInfo))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := telemetry.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
	return reader
}

// emitSDKDiagnostic makes the API's internal logger report one Error line: an
// unparsable trace endpoint in the environment is logged by the exporter
// constructor through it.
func emitSDKDiagnostic(t *testing.T) {
	t.Helper()
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "http://[::1")
	exporter, err := otlptracehttp.New(context.Background())
	if err == nil {
		_ = exporter.Shutdown(context.Background())
	}
}

func TestRefusalTelemetryFixtureRestoresDiagnosticGlobals(t *testing.T) {
	var standardLog, slogOut bytes.Buffer
	var handled []error
	var sdkLines []string
	probeSlog := slog.New(slog.NewTextHandler(&slogOut, nil))
	probeSDK := funcr.New(func(prefix, args string) { sdkLines = append(sdkLines, prefix+args) }, funcr.Options{})
	probeMeter, probeTracer := sdkmetric.NewMeterProvider(), sdktrace.NewTracerProvider()
	probePropagator := propagation.TraceContext{}

	restoreDiagnosticGlobals(t, defaultSDKDiagnosticLogger())
	slog.SetDefault(probeSlog)
	slog.SetLogLoggerLevel(slog.LevelWarn)
	log.SetOutput(&standardLog)
	log.SetFlags(log.Lmsgprefix)
	log.SetPrefix("probe: ")
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { handled = append(handled, err) }))
	otel.SetLogger(probeSDK)
	otel.SetMeterProvider(probeMeter)
	otel.SetTracerProvider(probeTracer)
	otel.SetTextMapPropagator(probePropagator)

	t.Run("fixture", func(t *testing.T) {
		installRefusalTelemetry(t, probeSDK)
		// The fixture really does take the diagnostic globals over; without
		// this the restoration below would assert nothing.
		log.Print("during")
		otel.Handle(errors.New("during"))
		emitSDKDiagnostic(t)
		if standardLog.Len() != 0 || len(handled) != 0 || len(sdkLines) != 0 {
			t.Fatalf("fixture left diagnostics open: log=%q handled=%v sdk=%q", standardLog.String(), handled, sdkLines)
		}
	})

	if got := slog.Default(); got != probeSlog {
		t.Error("default slog logger not restored")
	}
	if got := slog.SetLogLoggerLevel(slog.LevelWarn); got != slog.LevelWarn {
		t.Errorf("standard-log bridge level = %v, want %v", got, slog.LevelWarn)
	}
	if log.Flags() != log.Lmsgprefix || log.Prefix() != "probe: " {
		t.Errorf("standard log flags/prefix = %d/%q", log.Flags(), log.Prefix())
	}
	log.Print("after")
	if got := standardLog.String(); got != "probe: after\n" {
		t.Errorf("standard log output after fixture = %q", got)
	}
	slog.Default().Warn("after")
	if !strings.Contains(slogOut.String(), `msg=after`) {
		t.Errorf("default slog output after fixture = %q", slogOut.String())
	}
	otel.Handle(errors.New("after"))
	if len(handled) != 1 || handled[0].Error() != "after" {
		t.Errorf("SDK error handler after fixture saw %v", handled)
	}
	emitSDKDiagnostic(t)
	if len(sdkLines) == 0 {
		t.Error("SDK internal logger not restored")
	}
	if otel.GetMeterProvider() != probeMeter || otel.GetTracerProvider() != probeTracer {
		t.Error("meter/tracer provider not restored")
	}
	if got := otel.GetTextMapPropagator().Fields(); len(got) != 2 || got[0] != "traceparent" {
		t.Errorf("propagator fields = %v", got)
	}
}
