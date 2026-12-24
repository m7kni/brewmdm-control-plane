package schema

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// BindAgentOrigin initializes the instance's agent API origin through the
// migration authority and returns the origin that is bound. The first binding
// wins for the life of the instance: a later configuration that differs changes
// nothing here, and the caller decides what stays closed because of it. It is
// independent of the public origin and is never derived from a request.
func BindAgentOrigin(ctx context.Context, pool *pgxpool.Pool, configured string) (string, error) {
	return BindAgentOriginAfterValidation(ctx, pool, configured, nil)
}

// BindAgentOriginAfterValidation validates the effective origin before writing
// a first binding. The callback runs under the instance row lock and must only
// assemble in-memory state. Nothing it prepares may be used until commit succeeds.
func BindAgentOriginAfterValidation(ctx context.Context, pool *pgxpool.Pool, configured string, validate func(string) error) (string, error) {
	if pool == nil || configured == "" {
		return "", errors.New("agent origin binding is required")
	}
	bound := ""
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		var persisted pgtype.Text
		if err := tx.QueryRow(ctx, `
			SELECT agent_origin
			FROM brewmdm_instance_identity
			WHERE singleton
			FOR UPDATE`).Scan(&persisted); err != nil {
			return errors.New("agent origin binding is unavailable")
		}
		bound = configured
		if persisted.Valid {
			bound = persisted.String
		}
		if validate != nil {
			if err := validate(bound); err != nil {
				return err
			}
		}
		if persisted.Valid {
			return nil
		}
		if _, err := tx.Exec(ctx, `
			UPDATE brewmdm_instance_identity
			SET agent_origin = $1
			WHERE singleton AND agent_origin IS NULL`, configured); err != nil {
			return errors.New("agent origin binding failed")
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return bound, nil
}
