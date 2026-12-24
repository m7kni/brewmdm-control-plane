package store_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/attribute"
)

// withHelperTx is a package-local transaction helper, like the ones other
// packages keep around store.WithTx. It is never the answer to "who opened this".
func withHelperTx(ctx context.Context, pool *pgxpool.Pool, operation func(pgx.Tx) error) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, operation)
}

func helperWrappedCaller(ctx context.Context, pool *pgxpool.Pool) error {
	return withHelperTx(ctx, pool, func(pgx.Tx) error { return nil })
}

// nestedWithTx stacks helper frames deeper than any fixed frame budget.
func nestedWithTx(ctx context.Context, pool *pgxpool.Pool, depth int) error {
	if depth == 0 {
		return store.WithTx(ctx, pool, pgx.TxOptions{}, func(pgx.Tx) error { return nil })
	}
	return nestedWithTx(ctx, pool, depth-1)
}

// withOwnerScope and runInTx are generic transaction helpers whose names do not
// end in Tx or Transaction after "with"; like the ones services keep around
// store.WithTx, they are never the answer to "who opened this".
func withOwnerScope(ctx context.Context, pool *pgxpool.Pool, operation func(pgx.Tx) error) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, operation)
}

func runInTx(ctx context.Context, pool *pgxpool.Pool, operation func(pgx.Tx) error) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, operation)
}

func scopeWrappedCaller(ctx context.Context, pool *pgxpool.Pool) error {
	return withOwnerScope(ctx, pool, func(pgx.Tx) error { return nil })
}

func runInTxWrappedCaller(ctx context.Context, pool *pgxpool.Pool) error {
	return runInTx(ctx, pool, func(pgx.Tx) error { return nil })
}

func deepWrappedCaller(ctx context.Context, pool *pgxpool.Pool) error {
	// Deeper than the initial 64-frame buffer, so the caller is only found once
	// transactionCaller has grown it.
	return nestedWithTx(ctx, pool, 100)
}

func TestUnnamedStoreTransactionFailureSkipsHelpersAndDeepStacks(t *testing.T) {
	harness := testdb.StartEmpty(t)
	fault := errors.New("synthetic-driver-marker")
	for _, tc := range []struct {
		name string
		run  func(context.Context, *pgxpool.Pool) error
		want string
	}{
		{"helper", helperWrappedCaller, "store_test.helperWrappedCaller"},
		{"deep", deepWrappedCaller, "store_test.deepWrappedCaller"},
		{"generic with helper", scopeWrappedCaller, "store_test.scopeWrappedCaller"},
		{"generic run-in helper", runInTxWrappedCaller, "store_test.runInTxWrappedCaller"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := harness.ApplicationPool().Config()
			cfg.MinConns, cfg.MinIdleConns = 0, 0
			cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return fault }
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatalf("construct fault pool: %v", err)
			}
			defer pool.Close()

			capture := obstest.NewCapture(t)
			ctx = obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
			if err := tc.run(ctx, pool); !errors.Is(err, fault) {
				t.Fatalf("failure = %v, want the acquire fault", err)
			}
			if len(capture.Logs) != 1 {
				t.Fatalf("exported logs = %d, want one transaction failure", len(capture.Logs))
			}
			var function string
			capture.Logs[0].WalkAttributes(func(kv attribute.KeyValue) bool {
				if kv.Key == "code.function.name" {
					function = kv.Value.AsString()
				}
				return true
			})
			if !strings.HasSuffix(function, tc.want) {
				t.Errorf("code.function.name = %q, want the function ending %q", function, tc.want)
			}
		})
	}
}
