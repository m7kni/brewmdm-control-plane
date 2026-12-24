package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/usernamereportcmd"
)

// userDisplayNameReportCommand is a read-only report, not a check: it exits zero
// whether or not it finds anything.
const userDisplayNameReportCommand = "user-display-name-report"

func runUserDisplayNameReport(ctx context.Context, stdout io.Writer) error {
	if stdout == nil {
		return errors.New("user display name report stdout is unavailable")
	}
	processConfig, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return err
	}
	ctx, stopTelemetry, err := startDatabaseCommandTelemetry(ctx, processConfig)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	applicationPool, closePool, err := openPool(ctx, processConfig.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return err
	}
	defer closePool()
	if err := applicationPool.Ping(ctx); err != nil {
		return errors.New("application database is unavailable")
	}
	if err := verifyDatabaseRole(ctx, applicationPool, "brewmdm_app"); err != nil {
		return errors.New("application database authority is invalid")
	}
	return usernamereportcmd.Run(ctx, applicationPool, stdout)
}
