package adesync

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// waitLockWaiters waits until n backends of this database wait on a
// heavyweight lock (a row lock wait is a tuple or transaction lock wait), or
// fails if ended delivers first.
func waitLockWaiters(ctx context.Context, t *testing.T, h *testdb.Harness, n int, ended <-chan error) {
	t.Helper()
	for {
		select {
		case err := <-ended:
			t.Fatalf("watched operation ended before %d lock waiters: %v", n, err)
		default:
		}
		var waiting int
		if err := h.MigrationPool().QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting >= n {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("lock waiters=%d want %d: %v", waiting, n, ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// BMC-0340: initial-window check-ins and SCEP issuances hold the sync-state
// fence (FOR SHARE) while they wait on their own later locks, so overlapping
// readers can hold it continuously. A sync, assignment or receipt writer that
// is waiting for the fence must be admitted before a reader that arrives after
// it; otherwise every new reader extends the writer's wait without bound.
//
// R1 holds the fence; the writer queues; R2 arrives; R1 commits. R2 must not
// be admitted until the writer has committed, which R2 observes as the
// writer's row from inside its own fenced transaction.
func TestSyncStateWritersAreNotStarvedByFenceReaders(t *testing.T) {
	t.Parallel()
	writers := []struct {
		name    string
		written string
		run     func(context.Context, *PostgresStore, Binding) error
	}{
		{"sync-registration", `SELECT count(*) FROM mdm_ade_sync_attempts WHERE server_id=$1`, func(ctx context.Context, s *PostgresStore, b Binding) error {
			tx, err := s.BeginSync(ctx, b)
			if err == nil {
				tx.Close(ctx)
			}
			return err
		}},
		{"assignment-intent", `SELECT count(*) FROM mdm_ade_assignment_intents WHERE server_id=$1`, func(ctx context.Context, s *PostgresStore, b Binding) error {
			_, err := s.registerAssignment(ctx, b, "profile", []string{"A"}, 1)
			return err
		}},
		{"assignment-receipt", `SELECT count(*) FROM mdm_ade_bridge_assignment_receipts WHERE server_id=$1`, func(ctx context.Context, s *PostgresStore, b Binding) error {
			return s.SaveAssignment(ctx, b, "profile", map[string]string{"A": "SUCCESS"}, 1)
		}},
	}
	for _, writer := range writers {
		t.Run(writer.name, func(t *testing.T) {
			h, store := database(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			b := Binding{"server", "v1"}
			seedRegistrationAssignment(ctx, t, store, b)
			var before int
			if err := h.ApplicationPool().QueryRow(ctx, writer.written, b.ServerID).Scan(&before); err != nil {
				t.Fatal(err)
			}
			reader := func() pgx.Tx {
				t.Helper()
				tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
				return tx
			}
			first := reader()
			if err := HoldBridgeAssignmentFence(ctx, first, b.ServerID); err != nil {
				t.Fatal(err)
			}
			written := make(chan error, 1)
			go func() { written <- writer.run(ctx, store, b) }()
			waitLockWaiters(ctx, t, h, 1, written)

			second := reader()
			admitted := make(chan error, 1)
			go func() { admitted <- HoldBridgeAssignmentFence(ctx, second, b.ServerID) }()
			// Either the late reader is admitted at once (the writer is being
			// overtaken) or it queues as a second waiter.
			for queued := false; !queued; {
				select {
				case err := <-admitted:
					t.Fatalf("a fence reader arriving after a waiting %s writer was admitted ahead of it (err=%v): overlapping readers starve the writer", writer.name, err)
				default:
				}
				var waiting int
				if err := h.MigrationPool().QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				queued = waiting >= 2
				if !queued {
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-time.After(20 * time.Millisecond):
					}
				}
			}
			if err := first.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-admitted; err != nil {
				t.Fatal("late fence reader", err)
			}
			var after int
			if err := second.QueryRow(ctx, writer.written, b.ServerID).Scan(&after); err != nil {
				t.Fatal(err)
			}
			if after != before+1 {
				t.Fatalf("the late fence reader was admitted before the queued %s writer committed (rows %d -> %d)", writer.name, before, after)
			}
			if err := second.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-written; err != nil {
				t.Fatalf("%s writer: %v", writer.name, err)
			}
		})
	}
}

// pageBeginTracer pauses the second transaction start on its connection
// pool, which in BeginSync is the page transaction's: the first belongs to
// registerSyncAttempt, whose transaction has committed by then. It lets a
// test admit a fence reader between the two, before the page transaction
// takes any lock.
type pageBeginTracer struct {
	seen    atomic.Int32
	reached chan struct{}
	release chan struct{}
}

func (p *pageBeginTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(data.SQL)), "begin") && p.seen.Add(1) == 2 {
		close(p.reached)
		<-p.release
	}
	return ctx
}

func (*pageBeginTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// BMC-0340: BeginSync's page
// transaction is a sync-state writer of its own, separate from the committed
// registration, and it takes the fairness gate too. A fence reader holds the
// gate when the page transaction starts; a second reader that arrives while
// the page transaction waits must queue behind it, and is admitted only once
// the page transaction has committed, which it observes as the new receipt.
func TestBeginSyncPageTransactionIsNotStarvedByFenceReaders(t *testing.T) {
	t.Parallel()
	h, seedStore := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	seedRegistrationAssignment(ctx, t, seedStore, b)
	tracer := &pageBeginTracer{reached: make(chan struct{}), release: make(chan struct{})}
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Cleanups run last in, first out: the readers' rollbacks, registered
	// later, release their locks before the pool waits for its connections.
	t.Cleanup(pool.Close)
	store, err := NewPostgresStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	reader := func() pgx.Tx {
		t.Helper()
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		return tx
	}
	type begun struct {
		tx  SyncTransaction
		err error
	}
	began := make(chan begun, 1)
	var page SyncTransaction
	t.Cleanup(func() {
		// After a failure the page transaction may still be in flight; the
		// readers' rollbacks (later cleanups, run first) let it finish.
		if page == nil {
			select {
			case out := <-began:
				page = out.tx
			case <-time.After(10 * time.Second):
			}
		}
		if page != nil {
			page.Close(context.Background())
		}
	})
	// Registered after the page cleanup so it runs before it: a paused page
	// transaction is released first, then closed, then the pool closes.
	released := false
	t.Cleanup(func() {
		if !released {
			close(tracer.release)
		}
	})
	go func() {
		tx, err := store.BeginSync(ctx, b)
		began <- begun{tx, err}
	}()
	select {
	case <-tracer.reached:
	case out := <-began:
		page = out.tx
		t.Fatalf("BeginSync returned without opening a page transaction: %v", out.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Registration has committed; the page transaction has not begun. The
	// first reader takes the fence now.
	first := reader()
	if err = HoldBridgeAssignmentFence(ctx, first, b.ServerID); err != nil {
		t.Fatal(err)
	}
	close(tracer.release)
	released = true
	pageEnded := make(chan error, 1)
	go func() {
		// Report an early return of BeginSync to the waiter watch, and pass
		// the result on.
		out := <-began
		if out.err != nil {
			pageEnded <- out.err
		} else {
			pageEnded <- errors.New("returned while the fence was held")
		}
		began <- out
	}()
	waitLockWaiters(ctx, t, h, 1, pageEnded)

	second := reader()
	admitted := make(chan error, 1)
	go func() { admitted <- HoldBridgeAssignmentFence(ctx, second, b.ServerID) }()
	for queued := false; !queued; {
		select {
		case err := <-admitted:
			t.Fatalf("a fence reader arriving after the waiting BeginSync page transaction was admitted ahead of it (err=%v): overlapping readers starve the page transaction", err)
		default:
		}
		var waiting int
		if err := h.MigrationPool().QueryRow(ctx, `SELECT count(DISTINCT l.pid) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE NOT l.granted AND a.datname=current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		queued = waiting >= 2
		if !queued {
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(20 * time.Millisecond):
			}
		}
	}
	if err = first.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if signal := <-pageEnded; signal == nil {
		t.Fatal("the page transaction watch reported no result")
	}
	out := <-began
	page = out.tx
	if out.err != nil {
		t.Fatal("BeginSync page transaction", out.err)
	}
	select {
	case err := <-admitted:
		t.Fatalf("a fence reader was admitted while the BeginSync page transaction held the sync-state row (err=%v)", err)
	default:
	}
	if err = out.tx.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if err = out.tx.Commit(ctx, Cursor{"PAGE-GATE", fixtureNow}); err != nil {
		t.Fatal(err)
	}
	var committed string
	if err = h.MigrationPool().QueryRow(ctx, `SELECT bridge_receipt_id::text FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&committed); err != nil {
		t.Fatal(err)
	}
	if err = <-admitted; err != nil {
		t.Fatal("late fence reader", err)
	}
	var seen string
	if err = second.QueryRow(ctx, `SELECT bridge_receipt_id::text FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&seen); err != nil {
		t.Fatal(err)
	}
	if seen != committed {
		t.Fatalf("the late fence reader was admitted before the page transaction committed (receipt %s, page %s)", seen, committed)
	}
	if err = second.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
