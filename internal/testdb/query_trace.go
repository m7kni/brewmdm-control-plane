package testdb

import (
	"context"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// QueryTrace counts round trips on an isolated application pool. It never records arguments.
type QueryTrace struct {
	mu    sync.Mutex
	calls int
	rows  int64
	match func(string) bool
}

func TraceQueries(t testing.TB, source *pgxpool.Pool, match func(string) bool) (*pgxpool.Pool, *QueryTrace) {
	t.Helper()
	trace := &QueryTrace{match: match}
	config := source.Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, trace
}

type traceMatch struct{}

func (c *QueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, traceMatch{}, c.match(data.SQL))
}
func (c *QueryTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if ctx.Value(traceMatch{}) == true {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.calls++
		c.rows += data.CommandTag.RowsAffected()
	}
}

func (c *QueryTrace) Take() (int, int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	calls, rows := c.calls, c.rows
	c.calls, c.rows = 0, 0
	return calls, rows
}
