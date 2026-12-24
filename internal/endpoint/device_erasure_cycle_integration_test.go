package endpoint_test

import (
	"context"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/devicedb"
)

// Only the mounted erasure service uses this pool. Pause before sending
// the first retired-row query and before sending the second BEGIN.
type erasureCycleGate struct {
	target                 chan uint32
	proceed, retry, resume chan struct{}
	first, second          sync.Once
}

func newErasureCycleGate(t *testing.T, pool *pgxpool.Pool) (*pgxpool.Pool, *erasureCycleGate) {
	t.Helper()
	gate := &erasureCycleGate{target: make(chan uint32, 1), proceed: make(chan struct{}), retry: make(chan struct{}), resume: make(chan struct{})}
	cfg := pool.Config()
	cfg.ConnConfig.Tracer = gate
	traced, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	return traced, gate
}

func (g *erasureCycleGate) TraceQueryStart(ctx context.Context, c *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.HasPrefix(data.SQL, "SELECT name,status FROM managed_endpoints WHERE id=$1 AND status='revoked' FOR UPDATE") {
		g.first.Do(func() {
			g.target <- c.PgConn().PID()
			select {
			case <-g.proceed:
			case <-ctx.Done():
			}
		})
	}
	if strings.HasPrefix(strings.ToLower(data.SQL), "begin") {
		select {
		case <-g.proceed:
			g.second.Do(func() {
				close(g.retry)
				select {
				case <-g.resume:
				case <-ctx.Done():
				}
			})
		default:
		}
	}
	return ctx
}
func (*erasureCycleGate) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// Both row waits are on the holder's transaction ID. The advisory wait
// must match every part of the granted tag. Materialise pg_locks once so
// different instants cannot supply different sides of the cycle.
const erasureGraph = `
WITH locks AS MATERIALIZED (
 SELECT * FROM pg_locks WHERE pid IN ($1,$2,$3)
), edges AS (
 SELECT w.pid waiter,h.pid holder,w.locktype,a.query
 FROM locks w JOIN locks h ON w.locktype=h.locktype AND w.pid<>h.pid
 JOIN pg_stat_activity a ON a.pid=w.pid AND a.state='active' AND a.wait_event_type='Lock'
 WHERE NOT w.granted AND h.granted AND h.mode='ExclusiveLock' AND (
 (w.locktype='transactionid' AND w.mode='ShareLock' AND w.transactionid=h.transactionid)
 OR (w.locktype='advisory' AND w.mode='ExclusiveLock'
 AND (w.database,w.classid,w.objid,w.objsubid)=(h.database,h.classid,h.objid,h.objsubid)))
)
SELECT EXISTS(SELECT FROM edges WHERE waiter=$2 AND holder=$3 AND locktype='transactionid'
 AND query LIKE '%mdm_agent_device_correlations%ORDER BY id FOR NO KEY UPDATE'),
 EXISTS(SELECT FROM edges WHERE waiter=$3 AND holder=$1 AND locktype='advisory'
 AND query LIKE 'SELECT pg_advisory_xact_lock(%brewmdm.catalogue.availability.reconciliation.v1%'),
 EXISTS(SELECT FROM edges WHERE waiter=$1 AND holder=$2 AND locktype='transactionid'
 AND query LIKE 'SELECT name,status FROM managed_endpoints WHERE id=$1 AND status=''revoked'' FOR UPDATE')`

func (g *erasureCycleGate) exercise(ctx context.Context, t *testing.T, cancel context.CancelFunc, pool *pgxpool.Pool, retired, active uuid.UUID, post func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	observer, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Release()
	inv, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	corr, err := pool.Begin(ctx)
	if err != nil {
		_ = inv.Rollback(ctx)
		t.Fatal(err)
	}
	pids := []int64{0, int64(corr.Conn().PgConn().PID()), int64(inv.Conn().PgConn().PID())}
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = inv.Rollback(cleanup)
		_ = corr.Rollback(cleanup)
		// Cancelling a blocked pgx query can close its connection asynchronously.
		// Joining the callers does not prove that PostgreSQL has finished aborting
		// their transactions. Require one fresh, complete observation of release
		// from the independent observer within the same cleanup deadline.
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			var free bool
			if err := observer.QueryRow(cleanup, `SELECT NOT EXISTS(SELECT FROM pg_stat_activity WHERE pid=ANY($1::bigint[]) AND xact_start IS NOT NULL)
 AND NOT EXISTS(SELECT FROM pg_locks WHERE pid=ANY($1::bigint[]))`, pids).Scan(&free); err != nil {
				t.Errorf("observe erasure worker cleanup: %v", err)
				return
			}
			if free {
				t.Logf("erasure workers joined with no transactions or locks: %v", pids)
				return
			}
			select {
			case <-tick.C:
			case <-cleanup.Done():
				t.Errorf("erasure workers retained a transaction or lock: %v", pids)
				return
			}
		}
	}()
	if _, err := devicedb.New(inv).LockActiveDeviceForSession(ctx, pgtype.UUID{Bytes: active, Valid: true}); err != nil {
		t.Fatal(err)
	}
	response := make(chan *httptest.ResponseRecorder, 1)
	workers.Go(func() { response <- post() })
	select {
	case pid := <-g.target:
		pids[0] = int64(pid)
	case <-response:
		t.Fatal("erasure did not reach the retired row")
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// Start both waits only after the HTTP handler has taken the catalogue
	// gate. No external call or transaction setup intervenes between edges.
	correlated, projected := make(chan error, 1), make(chan error, 1)
	workers.Go(func() { correlated <- mdm.LockCorrelationTargets(ctx, corr, []uuid.UUID{retired, active}, nil) })
	workers.Go(func() { projected <- store.LockCatalogueAvailabilityReconciliation(ctx, inv) })
	observing, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	opened := false
	var inventoryDone bool
	for {
		var row, gate, cycle bool
		if err := observer.QueryRow(observing, erasureGraph, pids[0], pids[1], pids[2]).Scan(&row, &gate, &cycle); err != nil {
			t.Fatalf("inconclusive graph observation: %v", err)
		}
		if row && gate && cycle {
			t.Fatalf("observed three-way wait in one lock snapshot: erasure %d -> correlation %d -> inventory %d -> erasure", pids[0], pids[1], pids[2])
		}
		if !opened && row && gate {
			close(g.proceed)
			opened = true
		}
		select {
		case err := <-correlated:
			t.Fatalf("correlation ended before inventory rollback, inconclusive: %v", err)
		case err := <-projected:
			if err != nil || !opened {
				t.Fatalf("inventory lost its prerequisite wait, inconclusive: %v", err)
			}
			inventoryDone = true
		case <-response:
			t.Fatal("erasure ended before retry, inconclusive")
		case <-observing.Done():
			t.Fatal("no decisive graph or retry")
		default:
		}
		if inventoryDone {
			select {
			case <-g.retry:
				if !row {
					continue
				}
				goto retry
			default:
			}
		}
	}
retry:
	var intact bool
	if err := observer.QueryRow(ctx, `SELECT EXISTS(SELECT FROM managed_endpoints WHERE id=$1 AND status='revoked')
 AND (SELECT count(*) FROM device_homebrew_inventory_current_packages WHERE device_id=$1)=2
 AND (SELECT devices_installed FROM homebrew_inventory_package_rollups WHERE token='rollup-shared')=2
 AND NOT EXISTS(SELECT FROM audit_events WHERE event_type='device.erased' AND subject_id=$1)`, retired).Scan(&intact); err != nil || !intact {
		t.Fatalf("partial erasure before second BEGIN: %v", err)
	}
	if err := inv.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-correlated; err != nil {
		t.Fatal(err)
	}
	if err := corr.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	close(g.resume)
	return <-response
}
