package obs

import (
	"context"
	"log"
	"log/slog"
	"sync/atomic"

	"github.com/go-logr/logr"
	"go.opentelemetry.io/otel"
)

// diagnosticIngress is the single closed boundary for SDK errors, the SDK's
// independent internal logr facade, and process standard-log diagnostics. It
// never retains caller text, errors, names or values. Set the guard before
// emission: even a log-export failure cannot recurse through another facade.
// Pre-provider reports can be lost; there is no alternate output or spool.
type diagnosticIngress struct {
	logger   *slog.Logger
	reported atomic.Bool
}

func installDiagnosticIngress(logger *slog.Logger) *diagnosticIngress {
	ingress := &diagnosticIngress{logger: logger}
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(error) { ingress.report() }))
	otel.SetLogger(logr.New(closedSDKLog{ingress: ingress}))
	// Close standard log before any exporter constructor can start a worker.
	// SetDefault temporarily replaces this writer, so its bridge must itself
	// target a closed handler, including writes already in flight at replacement.
	log.SetOutput(ingress)
	slog.SetDefault(standardLogSafeLogger(logger, ingress))
	log.SetOutput(ingress)
	return ingress
}

// Reserve a level for Go's standard-log bridge, not application records. This
// identifies the ingress by type/level; no message, error or peer-byte matching
// is involved. Keep it reserved for the process lifetime: a bridge writer can
// remain in flight after log.SetOutput has replaced it.
const standardDiagnosticLevel slog.Level = -1 << 30

func standardLogSafeLogger(logger *slog.Logger, ingress *diagnosticIngress) *slog.Logger {
	slog.SetLogLoggerLevel(standardDiagnosticLevel)
	return slog.New(standardDiagnosticHandler{Handler: logger.Handler(), ingress: ingress})
}

type standardDiagnosticHandler struct {
	slog.Handler
	ingress *diagnosticIngress
}

func (h standardDiagnosticHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level == standardDiagnosticLevel || h.Handler.Enabled(ctx, level)
}

func (h standardDiagnosticHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Level == standardDiagnosticLevel {
		h.ingress.report()
		return nil
	}
	return h.Handler.Handle(ctx, record)
}

func (h standardDiagnosticHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return standardDiagnosticHandler{Handler: h.Handler.WithAttrs(attrs), ingress: h.ingress}
}

func (h standardDiagnosticHandler) WithGroup(name string) slog.Handler {
	return standardDiagnosticHandler{Handler: h.Handler.WithGroup(name), ingress: h.ingress}
}

func (d *diagnosticIngress) report() {
	if d.reported.CompareAndSwap(false, true) {
		d.logger.Error("OpenTelemetry export unavailable", "error.type", "unavailable", "error.subsystem", "telemetry")
	}
}

func (d *diagnosticIngress) Write(p []byte) (int, error) {
	d.report()
	return len(p), nil
}

// Verbose internal SDK chatter is disabled; errors enter the same closed path
// as otel.Handle. WithValues/WithName deliberately retain none of their inputs.
type closedSDKLog struct{ ingress *diagnosticIngress }

func (closedSDKLog) Init(logr.RuntimeInfo)            {}
func (closedSDKLog) Enabled(int) bool                 { return false }
func (closedSDKLog) Info(int, string, ...any)         {}
func (s closedSDKLog) Error(error, string, ...any)    { s.ingress.report() }
func (s closedSDKLog) WithValues(...any) logr.LogSink { return s }
func (s closedSDKLog) WithName(string) logr.LogSink   { return s }
