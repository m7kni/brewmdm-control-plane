package localadmin

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// StatesAcrossACommit reads the device facts, lets between commit other work,
// then reads the versions in the same READ COMMITTED transaction, the order
// every custody path uses, and returns each version's effective state.
func StatesAcrossACommit(ctx context.Context, pool *pgxpool.Pool, channel string, between func()) ([]string, error) {
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	facts, err := readDeviceFacts(ctx, tx, channel)
	if err != nil {
		return nil, err
	}
	between()
	versions, err := readVersions(ctx, tx, deviceScope(facts), noLimit, selectAll, uuid.Nil, false)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		out = append(out, v.effective())
	}
	return out, nil
}
