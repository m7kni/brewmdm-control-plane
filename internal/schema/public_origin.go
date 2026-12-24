package schema

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var ErrPublicOriginMismatch = errors.New("persisted public origin does not match process configuration")

// BindPublicOrigin initializes the instance's canonical origin through the
// migration authority, or verifies an exact existing binding. It never
// changes a bound origin.
func BindPublicOrigin(ctx context.Context, pool *pgxpool.Pool, publicOrigin string) error {
	if pool == nil || publicOrigin == "" {
		return errors.New("public origin binding is required")
	}
	return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var persisted pgtype.Text
		if err := tx.QueryRow(ctx, `
			SELECT public_origin
			FROM brewmdm_instance_identity
			WHERE singleton
			FOR UPDATE`).Scan(&persisted); err != nil {
			return errors.New("public origin binding is unavailable")
		}
		if !persisted.Valid {
			if _, err := tx.Exec(ctx, `
				UPDATE brewmdm_instance_identity
				SET public_origin = $1
				WHERE singleton AND public_origin IS NULL`, publicOrigin); err != nil {
				return errors.New("public origin binding failed")
			}
			return nil
		}
		if persisted.String != publicOrigin {
			return ErrPublicOriginMismatch
		}
		return nil
	})
}
