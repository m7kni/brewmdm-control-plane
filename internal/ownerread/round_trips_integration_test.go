package ownerread

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Count wire exchanges, not SQL statements. pgx sends the independent
// projections together on one connection in a repeatable-read snapshot.
type countingConn struct {
	net.Conn
	writes *atomic.Int64
}

func (c countingConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func TestOwnerProjectionRoundTrips(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAuthoritativeOwnerReadSchema(t)
	owner := seedOwnerReadSession(ctx, t, h, "owner", "general", "active", false)
	for _, name := range []string{"First", "Second", "Third"} {
		id := seedOwnerReadDevice(ctx, t, h, owner.UserID, name, "lab", time.Now().UTC())
		seedOwnerReadInventoryWithAgentVersion(ctx, t, h, id, "1.0.0")
	}
	var writes atomic.Int64
	cfg := h.ApplicationPool().Config()
	cfg.MaxConns, cfg.MinConns, cfg.MinIdleConns = 1, 0, 0
	dial := cfg.ConnConfig.DialFunc
	cfg.ConnConfig.DialFunc = func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return countingConn{c, &writes}, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	s := newOwnerReadTestService(t, h, 1)
	s.pool = pool
	first, err := s.ListDevicesQuery(ctx, owner, ListQuery{})
	if err != nil || first.NextCursor == nil {
		t.Fatalf("read first page: %v, cursor present %v", err, first.NextCursor != nil)
	}
	// Replay a signed cursor to freeze the liveness evaluation.
	query := ListQuery{Cursor: *first.NextCursor}
	measure := func(name string, budget int64, read func() (any, error)) {
		t.Helper()
		encoded := func() []byte {
			t.Helper()
			result, err := read()
			if err != nil {
				t.Fatal(err)
			}
			b, err := json.Marshal(result)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		want := encoded() // warm the statement cache
		writes.Store(0)
		got := encoded()
		count := writes.Load()
		t.Logf("%s: %d exchanges, %d bytes", name, count, len(got))
		if !bytes.Equal(got, want) {
			t.Errorf("%s response changed on a stable snapshot", name)
		}
		if count < 1 || count > budget {
			t.Errorf("%s: got %d round trips, want 1..%d", name, count, budget)
		}
	}
	measure("dashboard", 10, func() (any, error) { return s.Dashboard(ctx, owner) })
	measure("devices", 13, func() (any, error) { return s.ListDevicesQuery(ctx, owner, query) })
}
