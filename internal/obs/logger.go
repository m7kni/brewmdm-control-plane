package obs

import (
	"context"
	"log"
	"log/slog"

	"go.opentelemetry.io/contrib/bridges/otelslog"
	"go.opentelemetry.io/otel"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/noop"
)

// NewLogger can be constructed before telemetry. Until registration, records are
// discarded; there is intentionally no stdout/stderr transport or durable spool.
func NewLogger(level slog.Level) *slog.Logger {
	return slog.New(levelHandler{Handler: otelslog.NewHandler("brewmdm-control-plane", otelslog.WithLoggerProvider(runtimeLogProvider{})), level: level})
}

// Resolve the provider at emission, including for loggers created before startup
// registration. Do not retain an old provider across a process runtime restart.
type runtimeLogProvider struct{ noop.LoggerProvider }

func (runtimeLogProvider) Logger(name string, options ...otellog.LoggerOption) otellog.Logger {
	return runtimeLog{Logger: noop.NewLoggerProvider().Logger(name), name: name, options: options}
}

type runtimeLog struct {
	otellog.Logger
	name    string
	options []otellog.LoggerOption
}

func (l runtimeLog) Emit(ctx context.Context, record otellog.Record) {
	otel.GetLoggerProvider().Logger(l.name, l.options...).Emit(ctx, record)
}
func (l runtimeLog) Enabled(ctx context.Context, parameters otellog.EnabledParameters) bool {
	return otel.GetLoggerProvider().Logger(l.name, l.options...).Enabled(ctx, parameters)
}

type levelHandler struct {
	slog.Handler
	level slog.Level
}

func (h levelHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return level >= h.level && h.Handler.Enabled(ctx, level)
}
func (h levelHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return levelHandler{Handler: h.Handler.WithAttrs(attrs), level: h.level}
}
func (h levelHandler) WithGroup(name string) slog.Handler {
	return levelHandler{Handler: h.Handler.WithGroup(name), level: h.level}
}

// HTTPErrorLog deliberately drops arbitrary net/http error text, which may
// include peer addresses, request targets or certificate details.
func HTTPErrorLog(logger *slog.Logger) *log.Logger {
	if logger == nil {
		logger = Logger(context.Background())
	}
	return log.New(httpErrorWriter{logger}, "", 0)
}

type httpErrorWriter struct{ logger *slog.Logger }

func (w httpErrorWriter) Write(p []byte) (int, error) {
	w.logger.Error("HTTP server error", "error.type", "unavailable", "error.subsystem", "http-server")
	return len(p), nil
}

// Logger uses the operation logger and server-minted request ID, falling back
// only to the registered process logger, never to a separate output transport.
func Logger(ctx context.Context) *slog.Logger {
	logger := loggerFromContext(ctx)
	if logger == nil {
		logger = slog.Default()
	}
	return LoggerWithRequestID(ctx, logger)
}
