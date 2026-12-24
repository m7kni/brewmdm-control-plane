package main

import (
	"context"
	"errors"
	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

const policyWrappingKeySetting = "BREWMDM_POLICY_WRAPPING_KEY"

// checkPolicySigningKey names the policy wrapping key when it does not open the
// active policy signing key.
func checkPolicySigningKey(ctx context.Context, tx pgx.Tx, keys policy.WrappingKeyProvider) error {
	err := policy.CheckActiveSigningKey(ctx, tx, keys)
	if errors.Is(err, policy.ErrSigningKeyMismatch) {
		return config.StoredKeyMismatch(policyWrappingKeySetting, errUnverifiedInstanceKey)
	}
	return err
}

// reportPolicySigningKey logs a wrong policy wrapping key at startup. The server
// still starts: everything but new policy works, and the console shows the fault
// and how to repair it.
func reportPolicySigningKey(ctx context.Context, pool *pgxpool.Pool, keys policy.WrappingKeyProvider, logger *slog.Logger) error {
	err := pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		return checkPolicySigningKey(ctx, tx, keys)
	})
	if key, cause, mismatch := config.FailureDetails(err); mismatch {
		logger.ErrorContext(ctx, "the policy wrapping key does not open the policy signing key; Macs get no new policy until it is restored", "config.key", string(key), "error.type", string(cause))
		return nil
	}
	return err
}
