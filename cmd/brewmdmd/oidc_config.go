package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
)

// oidcConfigCommand is the deployment procedure for changing the OIDC startup
// binding (#1666): "brewmdmd oidc-config preflight" with the candidate
// environment while the old process still serves, then "brewmdmd oidc-config
// apply" with the same environment while the serving process is stopped.
// Both read the same startup trust as the daemon; neither prints a secret,
// subject or claim. On a database older than migration 164, both commands
// refuse and change nothing. First use an intermediate release that applies
// that migration while keeping the existing sign-in available.
const oidcConfigCommand = "oidc-config"

type oidcConfigResult struct {
	Action         string `json:"action"`
	Change         string `json:"change"`
	ConnectionID   string `json:"connectionId,omitempty"`
	Revision       int64  `json:"revision,omitempty"`
	Generation     int64  `json:"generation,omitempty"`
	AlreadyApplied bool   `json:"alreadyApplied,omitempty"`
}

func runOIDCConfigCommand(ctx context.Context, action string, stdout io.Writer) error {
	if stdout == nil {
		return errors.New("oidc-config stdout is unavailable")
	}
	if action != "preflight" && action != "apply" {
		return errors.New("oidc-config requires preflight or apply")
	}
	processConfig, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		return err
	}
	trustConfig, err := config.LoadServingOIDCTrust(os.LookupEnv, processConfig.PublicOrigin)
	if err != nil {
		return err
	}
	// Preflight can compare the carried key and version while the historical
	// delivery inputs are still available. Apply uses the clean serving input.
	if action == "apply" {
		if err := config.RefuseRetiredHumanAuthentication(os.LookupEnv); err != nil {
			return err
		}
	}
	mailQuota, err := config.LoadMailQuotaKey(os.LookupEnv)
	if err != nil {
		return err
	}
	trust, err := oidc.NewStartupTrust(trustConfig)
	if err != nil {
		return err
	}
	ctx, stopTelemetry, err := startDatabaseCommandTelemetry(ctx, processConfig)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	applicationPool, closeApplicationPool, err := openPool(ctx, processConfig.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return err
	}
	defer closeApplicationPool()
	if err := applicationPool.Ping(ctx); err != nil {
		return errors.New("application database is unavailable")
	}
	if err := verifyDatabaseRole(ctx, applicationPool, "brewmdm_app"); err != nil {
		return errors.New("application database authority is invalid")
	}
	// Checked before apply's schema step and before any provider request. No
	// candidate can exist on such a schema, so an apply that migrated it would
	// still fail, and the previous release could no longer restart.
	if err := oidc.RequireStartupBindingSchema(ctx, applicationPool); err != nil {
		if errors.Is(err, oidc.ErrBindingSchemaNotPrepared) {
			return closedStartupFailure(obs.StepSchema, obs.CauseSchemaUpgradeRequired, err.Error()+": "+schemaUpgradeInstruction, err)
		}
		return err
	}
	if err := preflightInstanceKeys(ctx, applicationPool, processConfig, mailQuota, false); err != nil {
		return err
	}
	if action == "apply" {
		// The serving process is stopped, so this command brings the schema
		// forward exactly as server startup would.
		if err := prepareOIDCApplySchema(ctx, applicationPool, processConfig, mailQuota); err != nil {
			return err
		}
		if err := access.ApplyReleaseGains(ctx, applicationPool); err != nil {
			return err
		}
		if err := preflightInstanceKeys(ctx, applicationPool, processConfig, mailQuota, false); err != nil {
			return err
		}
	}
	var change oidc.BindingChange
	if action == "preflight" {
		change, err = oidc.PreflightStartupBinding(ctx, applicationPool, trust, servingProviderClient())
	} else {
		change, err = oidc.ApplyStartupBinding(ctx, applicationPool, trust, audit.NewPostgresAppender())
	}
	if err != nil {
		return err
	}
	result := oidcConfigResult{Action: action, Change: string(change.Change), Revision: change.Revision, Generation: change.Generation, AlreadyApplied: change.AlreadyApplied}
	if action == "apply" {
		result.ConnectionID = change.ConnectionID.String()
	}
	return json.NewEncoder(stdout).Encode(result)
}

func prepareOIDCApplySchema(ctx context.Context, applicationPool *pgxpool.Pool, process config.Config, mailQuota config.MailQuotaKey) error {
	keys, err := loadMDMAssetKeys(process)
	if err != nil {
		return errors.New("BREWMDM_MDM_ASSET_KEY_REFERENCE is unavailable")
	}
	migrationPool, closeMigrationPool, err := openPool(ctx, process.MigrationDatabaseURL, obs.DatabaseMigration)
	if err != nil {
		return err
	}
	defer closeMigrationPool()
	// Another instance can accept the same keys. Compare the instance IDs
	// before schema preparation, using the migration pool that will write.
	if err := verifyOIDCApplyInstance(ctx, applicationPool, migrationPool, process); err != nil {
		return err
	}
	return prepareSchemaOnPool(ctx, migrationPool, process, mailQuota, keys)
}

func verifyOIDCApplyInstance(ctx context.Context, applicationPool, migrationPool *pgxpool.Pool, process config.Config) error {
	ctx, cancel := context.WithTimeout(ctx, process.MigrationApplyTimeout)
	defer cancel()
	const query = `SELECT instance_id FROM public.brewmdm_instance_identity WHERE singleton`
	var application, migration uuid.UUID
	if err := applicationPool.QueryRow(ctx, query).Scan(&application); err != nil || application == uuid.Nil {
		return errors.New("OIDC apply could not read the application database instance")
	}
	if err := migrationPool.QueryRow(ctx, query).Scan(&migration); err != nil || migration == uuid.Nil {
		return errors.New("OIDC apply could not read the migration database instance")
	}
	if migration != application {
		return errors.New("OIDC apply requires application and migration databases for the same instance")
	}
	return nil
}
