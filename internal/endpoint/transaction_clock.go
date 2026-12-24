package endpoint

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// TransactionClock is a transaction-scoped clock seam used by PostgreSQL
// integration tests to exercise exact expiry instants without wall-clock sleeps.
type TransactionClock func(context.Context, pgx.Tx) (time.Time, error)

func postgresTransactionClock(ctx context.Context, tx pgx.Tx) (time.Time, error) {
	return store.DatabaseNow(ctx, tx)
}
