package main

// This fixture keeps the development sign-in refusals (off by default, never on
// a production deployment) under test without compiling its constructors into
// the daemon. The sign-in itself is retired (#1670): no storage admits it.
import (
	"context"
	"errors"
	"io"
	"log/slog"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/devauth"
)

func newDevelopmentAuthRuntime(ctx context.Context, processConfig config.Config, pool *pgxpool.Pool, appender audit.Appender, logger *slog.Logger, random io.Reader) (_ *devauth.Authenticator, _ func() error, resultErr error) {
	defer func() {
		resultErr = newStartupFailure(startupSubsystemDevelopmentAuthentication, resultErr)
	}()
	noopCleanup := func() error { return nil }
	if !processConfig.DevAuthEnabled {
		return nil, noopCleanup, nil
	}
	if ctx == nil || pool == nil || appender == nil || logger == nil || random == nil {
		return nil, noopCleanup, errors.New("development authentication dependencies are unavailable")
	}
	credentialLease, err := devauth.AcquireCredentialFileLease(processConfig.DevAuthCredentialPath)
	if err != nil {
		return nil, noopCleanup, err
	}
	defer func() { resultErr = errors.Join(resultErr, credentialLease.Release()) }()
	productionIndicators := make([]string, 0, 2)
	if processConfig.Environment == config.EnvironmentProduction {
		productionIndicators = append(productionIndicators, "deployment-environment")
	}
	if !devauth.PermittedOrigin(processConfig.PublicOrigin) {
		productionIndicators = append(productionIndicators, "public-origin")
	}
	auditor, err := devauth.NewPostgresAuditor(pool, appender, processConfig.DevAuthOwnerUserID)
	if err != nil {
		return nil, noopCleanup, err
	}
	if _, _, err := devauth.New(true, productionIndicators, random, auditor); err != nil {
		return nil, noopCleanup, err
	}
	return nil, noopCleanup, errors.New("development authentication is retired")
}
