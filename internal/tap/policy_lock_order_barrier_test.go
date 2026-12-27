package tap

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// policyLockOrderBarrier pauses one real transaction straight after the first
// query that matches, while that transaction still holds every lock it has
// taken, and counts every 40P01 PostgreSQL returns on its pool. It supplies no
// rows: both racers run production code over the traced pool.
type policyLockOrderBarrier struct {
	match     func(string) bool
	once      sync.Once
	reached   chan struct{}
	release   chan struct{}
	released  sync.Once
	deadlocks atomic.Int32
}

type policyLockOrderKey struct{}

func newPolicyLockOrderBarrier(match func(string) bool) *policyLockOrderBarrier {
	return &policyLockOrderBarrier{match: match, reached: make(chan struct{}), release: make(chan struct{})}
}

func (b *policyLockOrderBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if b.match(data.SQL) {
		return context.WithValue(ctx, policyLockOrderKey{}, true)
	}
	return ctx
}

func (b *policyLockOrderBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40P01" {
		b.deadlocks.Add(1)
	}
	if data.Err == nil && ctx.Value(policyLockOrderKey{}) == true {
		b.once.Do(func() {
			close(b.reached)
			select {
			case <-b.release:
			case <-ctx.Done():
			}
		})
	}
}

func (b *policyLockOrderBarrier) open() { b.released.Do(func() { close(b.release) }) }

func policyLockOrderPool(ctx context.Context, t *testing.T, harness *testdb.Harness, barrier *policyLockOrderBarrier) *pgxpool.Pool {
	t.Helper()
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = barrier
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// racePolicyLockOrder runs held until the barrier pauses it with its locks
// held, starts waiter, waits until PostgreSQL reports a backend waiting on a
// lock, then releases held. The caller asserts both results and the barrier's
// deadlock count.
func racePolicyLockOrder(ctx context.Context, t *testing.T, harness *testdb.Harness, barrier *policyLockOrderBarrier, held, waiter func(context.Context) error) policyLockOrderOutcome {
	t.Helper()
	return racePolicyLockOrderWhileWaiting(ctx, t, harness, barrier, held, waiter, nil)
}

func racePolicyLockOrderWhileWaiting(ctx context.Context, t *testing.T, harness *testdb.Harness, barrier *policyLockOrderBarrier, held, waiter func(context.Context) error, whileWaiting func(context.Context)) policyLockOrderOutcome {
	t.Helper()
	defer barrier.open()
	heldResult, waiterResult := make(chan error, 1), make(chan error, 1)
	go func() { heldResult <- held(ctx) }()
	select {
	case <-barrier.reached:
	case err := <-heldResult:
		t.Fatalf("held transaction ended before its barrier: %v", err)
	case <-ctx.Done():
		t.Fatal("barrier not reached: ", ctx.Err())
	}
	go func() { waiterResult <- waiter(ctx) }()
	for {
		var waiting int
		if err := harness.AdminPool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-waiterResult:
			t.Fatalf("waiting transaction ended without meeting the held locks: %v", err)
		case <-ctx.Done():
			t.Fatal("no lock wait: ", ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
	if whileWaiting != nil {
		whileWaiting(ctx)
	}
	barrier.open()
	receive := func(results chan error) error {
		select {
		case err := <-results:
			return err
		case <-ctx.Done():
			t.Fatal("racer did not finish: ", ctx.Err())
			return nil
		}
	}
	return policyLockOrderOutcome{held: receive(heldResult), waiter: receive(waiterResult)}
}

type policyLockOrderOutcome struct{ held, waiter error }
