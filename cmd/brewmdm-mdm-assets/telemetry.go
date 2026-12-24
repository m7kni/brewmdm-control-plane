package main

import (
	"context"
	"log/slog"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// The existing asset runtime has its own closed identity, but construction,
// resources, exporters, global registration and shutdown are shared.
func newServiceTelemetry(_ context.Context, logger *slog.Logger, deployment, version string) (*obs.Telemetry, error) {
	return obs.NewTelemetry(obs.Resource{Service: obs.ServiceMDMAssets, ReleaseVersion: version, DeploymentEnvironment: obs.Environment(deployment), RuntimeName: obs.RuntimeGo}, logger)
}
