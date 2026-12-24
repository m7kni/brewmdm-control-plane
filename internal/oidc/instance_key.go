package oidc

import (
	"context"
	"crypto/sha256"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// VerifyServingAttemptBinding checks existing active trust before serving
// startup can prepare the schema. An absent installed digest is left to the
// ordinary startup binding rules. The offline candidate workflow does not use
// this check: it verifies the proposed digest in its own authority path.
func VerifyServingAttemptBinding(ctx context.Context, pool *pgxpool.Pool, trust StartupTrust) error {
	if pool == nil || !trust.valid() {
		return ErrStartupBindingInvalid
	}
	return pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly, IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		var hasBinding bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass('public.oidc_binding_candidates') IS NOT NULL`).Scan(&hasBinding); err != nil {
			return ErrStartupBindingUnavailable
		}
		if !hasBinding {
			return nil
		}
		active, err := readActiveBinding(ctx, tx, false)
		if err != nil || active == nil || len(active.trustDigest) == 0 {
			return err
		}
		if len(active.trustDigest) != sha256.Size {
			return ErrStartupBindingUnavailable
		}
		selector, err := scanEmergencySelector(tx.QueryRow(ctx, `SELECT s.connection_id, s.subject, s.claim_name,
 to_jsonb(s)->>'claim_value', s.generation, s.protected_user_id, s.protected_identity_id
 FROM public.oidc_emergency_selectors s WHERE s.singleton`))
		if err != nil {
			return err
		}
		if !trust.boundTo(active, selector) {
			return ErrStartupBindingMismatch
		}
		return nil
	})
}
