package fleetbrewfilesuite

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// The tracer pauses actual database transport at an observable transaction
// boundary. It supplies no rows or collaborators and records real deadlock SQLSTATEs.
type applyQueryBarrier struct {
	match     func(string) bool
	after     bool
	once      sync.Once
	reached   chan struct{}
	release   chan struct{}
	deadlocks atomic.Int32
}

func newApplyQueryBarrier(match func(string) bool, after bool) *applyQueryBarrier {
	return &applyQueryBarrier{match: match, after: after, reached: make(chan struct{}), release: make(chan struct{}, 1)}
}

func (b *applyQueryBarrier) pause(ctx context.Context) {
	b.once.Do(func() {
		close(b.reached)
		select {
		case <-b.release:
		case <-ctx.Done():
		}
	})
}

type applyQueryKey struct{}

func (b *applyQueryBarrier) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if b.match(data.SQL) {
		if b.after {
			return context.WithValue(ctx, applyQueryKey{}, true)
		}
		b.pause(ctx)
	}
	return ctx
}

func (b *applyQueryBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var pgErr *pgconn.PgError
	if errors.As(data.Err, &pgErr) && pgErr.Code == "40P01" {
		b.deadlocks.Add(1)
	}
	if b.after && ctx.Value(applyQueryKey{}) == true {
		b.pause(ctx)
	}
}

func tracedApplyPool(t *testing.T, f *fleetApplyFixture, b *applyQueryBarrier) *pgxpool.Pool {
	t.Helper()
	config := f.h.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = b
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func tracedApplyService(t *testing.T, f *fleetApplyFixture, pool *pgxpool.Pool) *fleetconfig.ApplyService {
	t.Helper()
	service, err := fleetconfig.NewApplyService(pool, fleetconfig.Limits{MaximumTargets: 100}, f.tokens, f.groups, f.brews, f.policy, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func waitApplyBarrier(ctx context.Context, t *testing.T, b *applyQueryBarrier) {
	t.Helper()
	select {
	case <-b.reached:
	case <-ctx.Done():
		t.Fatal("database barrier not reached: ", ctx.Err())
	}
}
