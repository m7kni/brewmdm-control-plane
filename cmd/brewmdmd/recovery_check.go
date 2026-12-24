package main

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

const recoveryCheckCommand = "recovery-check"

var (
	errRecoveryDatabase = errors.New("recovery check could not read the application database")
	errRecoverySchema   = errors.New("recovery check requires this release's schema marker")
	errRecoveryOrigin   = errors.New("recovery check requires the recorded public origin")
)

// runRecoveryConfigCheck stops at the same environment validation as serving,
// before telemetry, storage or provider access. It cannot verify a database.
func runRecoveryConfigCheck(output io.Writer) error {
	if output == nil {
		return errors.New("recovery check stdout is unavailable")
	}
	if _, _, err := loadServingConfiguration(os.LookupEnv); err != nil {
		return err
	}
	_, err := io.WriteString(output, "recovery serving configuration inputs verified; database not checked\n")
	return err
}

// runRecoveryCheck checks a database that has already been restored. Unlike
// normal startup, it does not migrate, bind the origin or record key checks.
func runRecoveryCheck(ctx context.Context, output io.Writer) error {
	if output == nil {
		return errors.New("recovery check stdout is unavailable")
	}
	process, auth, err := loadServingConfiguration(os.LookupEnv)
	if err != nil {
		return err
	}
	source, err := dbschema.Source()
	if err != nil {
		return errRecoverySchema
	}
	ctx, stopTelemetry, err := startDatabaseCommandTelemetry(ctx, process)
	if err != nil {
		return err
	}
	defer stopTelemetry()
	ctx, cancel := context.WithTimeout(ctx, process.MigrationApplyTimeout)
	defer cancel()
	pool, closePool, err := openPool(ctx, process.DatabaseURL, obs.DatabaseApplication)
	if err != nil {
		return errRecoveryDatabase
	}
	defer closePool()

	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := verifyDatabaseRole(ctx, tx, "brewmdm_app"); err != nil {
			return errRecoveryDatabase
		}
		var digest string
		if err := tx.QueryRow(ctx, `SELECT digest FROM public.brewmdm_schema_state WHERE singleton`).Scan(&digest); err != nil || digest != source.HexDigest() {
			return errRecoverySchema
		}
		var sameOrigin bool
		var agentOrigin *string
		if err := tx.QueryRow(ctx, `SELECT coalesce(public_origin = $1, false), agent_origin FROM public.brewmdm_instance_identity WHERE singleton`, process.PublicOrigin).Scan(&sameOrigin, &agentOrigin); err != nil || !sameOrigin {
			return errRecoveryOrigin
		}
		// A first serving start may still choose an origin. Only validate a
		// binding that already exists; this command never creates one.
		if agentOrigin != nil {
			if err := validateServingAgentOrigin(process, *agentOrigin); err != nil {
				return err
			}
		}
		if err := checkInstanceKeys(ctx, tx, process, auth.mailQuota, requireInstanceKeys); err != nil {
			return err
		}
		policyKeys, err := policy.NewStaticWrappingKeyProvider(1, process.PolicyWrappingKey())
		if err != nil {
			return err
		}
		return checkPolicySigningKey(ctx, tx, policyKeys)
	})
	if err != nil {
		if _, _, closed := config.FailureDetails(err); closed || errors.Is(err, errRecoverySchema) || errors.Is(err, errRecoveryOrigin) || errors.Is(err, errServingAgentOriginMismatch) || errors.Is(err, errRecoveryKeysMissing) {
			return err
		}
		return errRecoveryDatabase
	}
	// The attempt key belongs to the installed Owner sign-in binding, not to
	// the durable key-check table. Use startup's read-only check; do not
	// contact the provider or stage a candidate as oidc-config preflight does.
	if err := verifyServingTrustBeforeSchema(ctx, pool, process, auth.trust); err != nil {
		return err
	}
	_, err = io.WriteString(output, "recovery schema marker, public origin and recorded keys verified\n")
	return err
}
