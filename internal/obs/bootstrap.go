package obs

import (
	"errors"
	"log/slog"
	"os"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/resource"
)

// NewBootstrapDiagnosticTelemetry is reserved for a daemon whose configuration
// was refused before normal telemetry existed. It deliberately identifies no
// real deployment/version and never consults resource identity environment
// overrides. Exporter endpoints/options and the closed diagnostic ingress are
// unchanged. Constructor/export failure remains undeliverable: no fallback.
// This is not a normal startup resource or a caller-resource escape hatch.
func NewBootstrapDiagnosticTelemetry(logger *slog.Logger) (*Telemetry, error) {
	if logger == nil {
		logger = NewLogger(slog.LevelInfo)
	}
	diagnostics := installDiagnosticIngress(logger)
	// SDK 1.47 WithResource merges resource.Environment even with an explicit
	// resource. Suppress only these two identity inputs while constructing the
	// three providers. This failure-only path has no normal runtime/worker; restore
	// the process environment afterward. Exporter configuration is never removed.
	for _, key := range []string{"OTEL_RESOURCE_ATTRIBUTES", "OTEL_SERVICE_NAME"} {
		value, present := os.LookupEnv(key)
		if err := os.Unsetenv(key); err != nil {
			return nil, errors.New("bootstrap resource isolation unavailable")
		}
		defer func() {
			if present {
				_ = os.Setenv(key, value)
			} else {
				_ = os.Unsetenv(key)
			}
		}()
	}
	instanceID, err := uuid.NewRandom()
	if err != nil {
		return nil, errors.New("observability runtime identity unavailable")
	}
	res := resource.NewSchemaless(
		attribute.String("service.name", "brewmdm-control-plane-bootstrap"),
		attribute.String("service.version", "unknown"),
		attribute.String("deployment.environment.name", "unknown"),
		attribute.String("runtime.name", string(RuntimeGo)),
		attribute.Int("brewmdm.schema.version", 1),
		attribute.String("service.instance.id", instanceID.String()),
	)
	telemetry, err := newTelemetryWithResource(res, Resource{}, diagnostics)
	if err != nil {
		return nil, err
	}
	telemetry.RegisterGlobals(logger)
	return telemetry, nil
}
