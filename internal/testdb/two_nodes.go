package testdb

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	twoNodeLimit = time.Minute
	twoNodePoll  = 10 * time.Millisecond
)

// RaceTwoNodes runs step on two nodes at once and returns each node's result.
// A node here is a connection pool of its own, opened from base's
// configuration, so the two share nothing but the database.
//
// Starting two goroutines does not make them overlap: the first can finish
// before the second begins, and then an unsafe step passes. So the caller names
// gate, the table the step writes its effect to. The gate is held against
// writes, and still open to reads and row locks, until each node has either
// finished or is waiting for a lock. By then both have made the reads their
// decision rests on, and neither has written. Only then are they let go.
//
// The race fails the test when neither node reached the gate, because it then
// proved nothing, and when a step returns an error.
func RaceTwoNodes[T any](ctx context.Context, t testing.TB, harness *Harness, base *pgxpool.Pool, gate string, step func(ctx context.Context, node int, pool *pgxpool.Pool) (T, error)) [2]T {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, twoNodeLimit)
	defer cancel()
	names := [2]string{"brewmdm-test-node-0", "brewmdm-test-node-1"}
	var pools [2]*pgxpool.Pool
	for node := range pools {
		config := base.Config()
		config.ConnConfig.RuntimeParams["application_name"] = names[node]
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatalf("open node %d pool: %v", node, err)
		}
		defer pool.Close()
		pools[node] = pool
	}
	holder, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatalf("open two-node gate: %v", err)
	}
	defer func() { _ = holder.Rollback(context.WithoutCancel(ctx)) }()
	if _, err := holder.Exec(ctx, "LOCK TABLE "+pgx.Identifier{gate}.Sanitize()+" IN SHARE MODE"); err != nil {
		t.Fatalf("hold two-node gate %s: %v", gate, err)
	}

	var results [2]T
	var failures [2]error
	var done [2]chan struct{}
	for node := range done {
		done[node] = make(chan struct{})
		go func() {
			defer close(done[node])
			results[node], failures[node] = step(ctx, node, pools[node])
		}()
	}
	// A failure below leaves the steps running. Cancel them before the pools
	// close, which waits for every connection to come back.
	defer func() {
		cancel()
		<-done[0]
		<-done[1]
	}()

	awaitTwoNodes(ctx, t, harness, holder.Conn().PgConn().PID(), gate, names, done)
	if err := holder.Rollback(ctx); err != nil {
		t.Fatalf("open two-node gate %s: %v", gate, err)
	}
	<-done[0]
	<-done[1]
	if err := errors.Join(failures[0], failures[1]); err != nil {
		t.Fatalf("two-node step: %v", err)
	}
	return results
}

// awaitTwoNodes returns once each node has finished or waits for a lock, with
// at least one of them waiting for the gate.
func awaitTwoNodes(ctx context.Context, t testing.TB, harness *Harness, gatePID uint32, gate string, names [2]string, done [2]chan struct{}) {
	t.Helper()
	for {
		rows, err := harness.AdminPool().Query(ctx, `SELECT application_name,$1::bigint=ANY(pg_blocking_pids(pid)::bigint[])
FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND application_name=ANY($2::text[])`, int64(gatePID), names[:])
		if err != nil {
			t.Fatalf("read two-node activity: %v", err)
		}
		var name string
		var blocked, reached bool
		waiting := map[string]bool{}
		if _, err = pgx.ForEachRow(rows, []any{&name, &blocked}, func() error {
			waiting[name] = true
			reached = reached || blocked
			return nil
		}); err != nil {
			t.Fatalf("read two-node activity: %v", err)
		}
		settled, finished := 0, 0
		for node := range done {
			select {
			case <-done[node]:
				settled++
				finished++
			default:
				if waiting[names[node]] {
					settled++
				}
			}
		}
		if finished == len(done) {
			t.Fatalf("neither node reached the two-node gate %s", gate)
		}
		if settled == len(done) && reached {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("nodes did not settle at the two-node gate %s: %v", gate, ctx.Err())
		case <-time.After(twoNodePoll):
		}
	}
}
