package deviceread

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

func TestCorrelationWriterFences(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin := resolutionSession(t, h, "admin")
	endpoint := resolutionAgent(t, h, admin.UserID)
	pool := h.ApplicationPool()
	const channel = "writer-a"
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0'),('writer-b','OTHER','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	identity := ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}
	service, err := NewService(pool, identity, 100)
	if err != nil {
		t.Fatal(err)
	}
	// A decision on a different channel holds the endpoint even before the
	// proposed link exists. NO KEY UPDATE permits the FK's KEY SHARE so
	// the foreign key alone cannot produce a false positive.
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR NO KEY UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	if err := mdm.LockDeviceChannel(ctx, holder, "writer-b"); err != nil {
		t.Fatal(err)
	}
	const key = "writer-fence-bind-key"
	attempt, stop := context.WithTimeout(ctx, 3*time.Second)
	_, err = service.ResolveCorrelation(attempt, admin, channel, &endpoint, key)
	stop()
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("cross-channel bind did not refuse contention: %v", err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, channel, &endpoint, key); err != nil {
		t.Fatal(err)
	}
	// The durable bind will promote high back to verified without moving the FK.
	if _, err := pool.Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='high',confidence='high' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	busy, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = busy.Rollback(context.Background()) }()
	if err := mdm.LockDeviceChannel(ctx, busy, channel); err != nil {
		t.Fatal(err)
	}
	// Benign contention defers the pass; it must not stop the runner.
	if err := service.Reconcile(ctx); err != nil {
		t.Errorf("status-only pass against busy channel: %v", err)
	}
	var status string
	var receipts int
	if err := pool.QueryRow(ctx, `SELECT status,(SELECT count(*) FROM mdm_correlation_resolutions) FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &receipts); err != nil || status != "high" || receipts != 1 {
		t.Errorf("refusal state %s/%d: %v", status, receipts, err)
	}
	if err := busy.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	// Reverse order: stop the real pass just before COMMIT and independently
	// contend on each target, including a manual unbind of the old endpoint.
	gate := &correlationCommitGate{ready: make(chan struct{}), release: make(chan struct{})}
	config := pool.Config()
	config.ConnConfig.Tracer = gate
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	writer, err := NewService(traced, identity, 100)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- writer.Reconcile(ctx) }()
	select {
	case <-gate.ready:
	case err := <-done:
		t.Fatalf("pass ended before commit: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	probe, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = probe.Rollback(context.Background()) }()
	if acquired, err := mdm.TryLockDeviceChannel(ctx, probe, channel); err != nil || acquired {
		t.Fatalf("channel free before commit: %v, %v", acquired, err)
	}
	var free bool
	if err := probe.QueryRow(ctx, `SELECT EXISTS(SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE SKIP LOCKED)`, endpoint).Scan(&free); err != nil || free {
		t.Fatalf("endpoint free before commit: %v, %v", free, err)
	}
	if _, err := service.ResolveCorrelation(ctx, admin, channel, nil, "writer-fence-unbind-key"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unbind did not refuse contention: %v", err)
	}
	close(gate.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT status FROM mdm_agent_device_correlations WHERE device_channel_id=$1 AND agent_device_id=$2`, channel, endpoint).Scan(&status); err != nil || status != "verified" {
		t.Fatalf("committed status %s: %v", status, err)
	}
}

func TestReconcileRecomputesAfterEndpointWait(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	admin := resolutionSession(t, h, "admin")
	endpoint := resolutionAgent(t, h, admin.UserID)
	pool := h.ApplicationPool()
	const channel = "changed-target"
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	if err := mdm.LockDeviceChannel(ctx, holder, channel); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- service.Reconcile(ctx) }()
	waitForBlockedBackend(ctx, t, h)
	// Change the tuple, but not the endpoint. Its FK alone cannot detect drift.
	if _, err := holder.Exec(ctx, `UPDATE mdm_devices SET serial_number='OTHER' WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	var status string
	var linked bool
	if err := pool.QueryRow(ctx, `SELECT status,agent_device_id IS NOT NULL FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &linked); err != nil || status != "uncorrelated" || linked {
		t.Fatalf("stale correlation after wait: %s/%v: %v", status, linked, err)
	}
}

func TestReconcileRediscoversErasedEndpoint(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	endpoint := resolutionAgent(t, h, resolutionSession(t, h, "admin").UserID)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('erased-target','SERIAL','Mac1','macOS','14.0')`); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := h.MigrationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(context.Background()) }()
	// Keep the pre-erasure tuple visible until reconciliation tries to lock it.
	for _, stmt := range []string{`DELETE FROM device_fact_heads WHERE device_id=$1`, `DELETE FROM device_fact_observations WHERE device_id=$1`, `DELETE FROM managed_endpoints WHERE id=$1`} {
		if tag, err := holder.Exec(ctx, stmt, endpoint); err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("erase fixture: %v %v", tag, err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- service.Reconcile(ctx) }()
	waitForBlockedBackend(ctx, t, h)
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("reconciliation did not rediscover erased endpoint: %v", err)
	}
	var unlinked bool
	if err := pool.QueryRow(ctx, `SELECT status='uncorrelated' AND agent_device_id IS NULL FROM mdm_agent_device_correlations WHERE device_channel_id='erased-target'`).Scan(&unlinked); err != nil || !unlinked {
		t.Fatalf("rediscovered mapping unlinked=%v: %v", unlinked, err)
	}
}

// Erasure holds its revoked endpoint and then try-locks every channel that a
// current or historical correlation names. A channel named only by an old
// resolution has a pending change that never involves that endpoint, so the
// pass meets the busy channel without waiting. Outlasting the immediate
// retries must defer the pass, not stop the runner, and publish nothing.
func TestReconcileDefersBusyErasureChannel(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	endpoint := resolutionAgent(t, h, resolutionSession(t, h, "admin").UserID)
	pool := h.ApplicationPool()
	const channel = "historic-channel"
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'OTHER','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	service, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	erasure, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = erasure.Rollback(context.Background()) }()
	if _, err := erasure.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR UPDATE`, endpoint); err != nil {
		t.Fatal(err)
	}
	if err := mdm.LockCorrelationTargets(ctx, erasure, nil, []string{channel}); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logged := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err := service.Reconcile(logged); err != nil {
		t.Fatalf("busy erasure channel stopped the reconcile runner: %v", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
		t.Fatalf("deferred pass logged a transaction failure: %s", logs.String())
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("deferred pass published %d rows: %v", rows, err)
	}
	if err := erasure.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var status string
	var linked bool
	if err := pool.QueryRow(ctx, `SELECT status,agent_device_id IS NOT NULL FROM mdm_agent_device_correlations WHERE device_channel_id=$1`, channel).Scan(&status, &linked); err != nil || status != "uncorrelated" || linked {
		t.Fatalf("later pass status=%s linked=%v: %v", status, linked, err)
	}
}

// A new Mac authenticating between discovery and the locked recompute changes
// the computed set on every attempt. That churn only means another writer was
// active: the pass must defer without publishing, and a later pass catches up.
func TestReconcileDefersConcurrentEnrolmentChurn(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	endpoint := resolutionAgent(t, h, resolutionSession(t, h, "admin").UserID)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES('linkable','SERIAL','Mac1','macOS','14.0')`); err != nil {
		t.Fatal(err)
	}
	churn := &enrolmentChurn{t: t, other: pool}
	config := pool.Config()
	config.ConnConfig.Tracer = churn
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(traced.Close)
	identity := ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}
	raced, err := NewService(traced, identity, 100)
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logged := obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	if err := raced.Reconcile(logged); err != nil {
		t.Fatalf("enrolment churn stopped the reconcile runner after %d interleavings: %v", churn.n.Load(), err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) {
		t.Fatalf("deferred pass logged a transaction failure: %s", logs.String())
	}
	if churn.n.Load() != reconcileAttempts {
		t.Fatalf("interleavings=%d, want one per attempt", churn.n.Load())
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("deferred pass published %d rows: %v", rows, err)
	}
	later, err := NewService(pool, identity, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := later.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var linked bool
	if err := pool.QueryRow(ctx, `SELECT agent_device_id=$1 FROM mdm_agent_device_correlations WHERE device_channel_id='linkable'`, endpoint).Scan(&linked); err != nil || !linked {
		t.Fatalf("later pass linked=%v: %v", linked, err)
	}
}

// enrolmentChurn commits one unrelated Mac each time the pass takes its
// endpoint locks, after discovery and before the locked recompute.
type enrolmentChurn struct {
	t     *testing.T
	other *pgxpool.Pool
	n     atomic.Int32
}

func (c *enrolmentChurn) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "FROM managed_endpoints /* mdm_agent_device_correlations */") {
		i := c.n.Add(1)
		if _, err := c.other.Exec(context.Background(), `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,$2,'Mac1','macOS','14.0')`, fmt.Sprintf("new-mac-%d", i), fmt.Sprintf("NEW-%d", i)); err != nil {
			c.t.Error(err)
		}
	}
	return ctx
}
func (*enrolmentChurn) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

type correlationCommitGate struct{ ready, release chan struct{} }

func (g *correlationCommitGate) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL == "commit" {
		close(g.ready)
		select {
		case <-g.release:
		case <-ctx.Done():
		}
	}
	return ctx
}
func (*correlationCommitGate) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// PostgreSQL wakes a transaction that waits on a row before the one it waited
// for has released its advisory locks. A bind that waited for the Mac's record
// can then still find the Mac's channel busy, so a lock that another writer is
// just releasing must not fail the bind.
func TestBindOutlastsALockThatIsBeingReleased(t *testing.T) {
	t.Parallel()
	h := startDeviceReadHarness(t)
	admin := resolutionSession(t, h, "admin")
	endpoint := resolutionAgent(t, h, admin.UserID)
	pool := h.ApplicationPool()
	const channel = "released-late"
	if _, err := pool.Exec(t.Context(), `INSERT INTO mdm_devices(device_channel_id,serial_number,model_identifier,operating_system,os_version) VALUES($1,'SERIAL','Mac1','macOS','14.0')`, channel); err != nil {
		t.Fatal(err)
	}
	for index, test := range []struct {
		name, attempt string
		hold          func(context.Context, pgx.Tx) error
	}{
		{"channel", "pg_try_advisory_xact_lock", func(ctx context.Context, tx pgx.Tx) error { return mdm.LockDeviceChannel(ctx, tx, channel) }},
		{"endpoint", "FOR NO KEY UPDATE NOWAIT", func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id=$1 FOR NO KEY UPDATE`, endpoint)
			return err
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			holder, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(context.Background()) }()
			if err := test.hold(ctx, holder); err != nil {
				t.Fatal(err)
			}
			release := &releaseAfterQuery{sql: test.attempt, release: func() error { return holder.Commit(ctx) }}
			config := pool.Config()
			config.ConnConfig.Tracer = release
			traced, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer traced.Close()
			service, err := NewService(traced, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
			if err != nil {
				t.Fatal(err)
			}
			bound, err := service.ResolveCorrelation(ctx, admin, channel, &endpoint, "released-late-bind-"+test.name)
			if release.tries.Load() == 0 || release.err != nil {
				t.Fatalf("the bind tried the held lock %d times, release: %v", release.tries.Load(), release.err)
			}
			if err != nil || bound.Status != "verified" {
				t.Fatalf("bind = %q, %v, want verified", bound.Status, err)
			}
			var resolutions int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_correlation_resolutions`).Scan(&resolutions); err != nil || resolutions != index+1 {
				t.Fatalf("%d resolutions, want %d: %v", resolutions, index+1, err)
			}
		})
	}
}

// releaseAfterQuery releases a lock once the first try to take it has ended.
type releaseAfterQuery struct {
	sql     string
	release func() error
	tries   atomic.Int32
	err     error
}

type releaseAfterQueryKey struct{}

func (r *releaseAfterQuery) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, releaseAfterQueryKey{}, strings.Contains(data.SQL, r.sql))
}

func (r *releaseAfterQuery) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	if tried, _ := ctx.Value(releaseAfterQueryKey{}).(bool); tried && r.tries.Add(1) == 1 {
		r.err = r.release()
	}
}
