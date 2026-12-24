package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/nestedkeyreportcmd"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// nestedKeyReportCommand is a read-only report, not a check: it exits zero
// whether or not it finds anything.
const nestedKeyReportCommand = "declaration-nested-key-report"

// payloadReportCommand lists stored declarations whose payload save validation
// now refuses. Like the nested-key report it only reads.
const payloadReportCommand = "declaration-payload-report"

func runNestedKeyReport(ctx context.Context, stdout io.Writer) error {
	return runStoredDeclarationReport(ctx, stdout, nestedkeyreportcmd.Run)
}

func runPayloadReport(ctx context.Context, stdout io.Writer) error {
	return runStoredDeclarationReport(ctx, stdout, nestedkeyreportcmd.RunPayloads)
}

func runStoredDeclarationReport(ctx context.Context, stdout io.Writer, report func(context.Context, *pgxpool.Pool, io.Writer) error) error {
	if stdout == nil {
		return errors.New("stored declaration report stdout is unavailable")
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
	return report(ctx, applicationPool, stdout)
}
