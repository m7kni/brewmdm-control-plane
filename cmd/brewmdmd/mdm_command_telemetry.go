package main

import (
	"context"
	"errors"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// startADECommandTelemetry owns telemetry for one operator command process. Call
// only after argument/configuration validation and the MDM enablement guard.
// Initialization failure refuses the operation with a closed error. Once the
// operation runs, export/shutdown failure must not change its result or stdout:
// the operation may already have committed and must not invite a false retry.
func startADECommandTelemetry(ctx context.Context, process config.Config) (context.Context, func(), error) {
	logger := obs.NewLogger(process.LogLevel)
	telemetry, err := obs.NewTelemetry(obs.Resource{
		ReleaseVersion:        process.ReleaseVersion,
		DeploymentEnvironment: obs.Environment(process.Environment),
		TelemetryEnvironment:  process.TelemetryEnvironment,
		RuntimeName:           obs.RuntimeGo,
	}, logger)
	if err != nil {
		return ctx, nil, errors.New("ADE operator telemetry unavailable")
	}
	return obs.WithLogger(ctx, logger), func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Telemetry.Shutdown emits closed diagnostics through its existing boundary.
		// Never expose or join the SDK error into the business command's result.
		_ = telemetry.Shutdown(shutdownCtx)
	}, nil
}
