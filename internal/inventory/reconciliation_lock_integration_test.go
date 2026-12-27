package inventory

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

// Each Accept runs its transaction synchronously with its own sample, even
// when the pool reuses a connection for another upload.
type reconciliationSample struct {
	requested, acquired, committed time.Time
}

type reconciliationTrace struct{}
type reconciliationQuery struct{}

func (tr reconciliationTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "pg_advisory_xact_lock(") && strings.Contains(data.SQL, "brewmdm.catalogue.availability.reconciliation.v1") {
		if sample, ok := ctx.Value(tr).(*reconciliationSample); ok && sample.requested.IsZero() {
			sample.requested = time.Now()
			return context.WithValue(ctx, reconciliationQuery{}, sample)
		}
	}
	return ctx
}

func (tr reconciliationTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil {
		return
	}
	if sample, ok := ctx.Value(reconciliationQuery{}).(*reconciliationSample); ok {
		sample.acquired = time.Now()
	}
	if data.CommandTag.String() == "COMMIT" {
		if sample, ok := ctx.Value(tr).(*reconciliationSample); ok {
			sample.committed = time.Now()
		}
	}
}

func TestInventoryReconciliationLockBurst(t *testing.T) {
	t.Parallel()
	// Include platform bindings and the patch rollup triggers in the measured transaction.
	h := startAdoptionInventorySchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.Tracer = reconciliationTrace{}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := NewService(pool, audit.NewPostgresAppender())
	const devices = 8
	var tokens [devices]endpoint.SessionTokenDigest
	for i := range tokens {
		tokens[i] = endpoint.SessionTokenDigest(seedAdoptionInventoryAuthority(ctx, t, h))
	}
	formulae := make([]inventoryFormula, 128)
	for i := range formulae {
		formulae[i] = inventoryFormula{token: fmt.Sprintf("tool-%03d", i), version: "1"}
	}
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	for step, phase := range []string{"baseline", "unchanged", "upgrade"} {
		if phase == "upgrade" {
			formulae[0].version = "2"
		}
		collected := base.Add(time.Duration(step) * time.Minute)
		raw := validInventorySnapshotForFormulae(t, collected, formulae...)
		var samples [devices]reconciliationSample
		var ready, done sync.WaitGroup
		ready.Add(devices)
		start := make(chan struct{})
		for i, token := range tokens {
			done.Go(func() {
				upload := context.WithValue(ctx, reconciliationTrace{}, &samples[i])
				ready.Done()
				<-start
				result, err := service.Accept(upload, token, raw)
				if err != nil || result.Status() != "committed" || !result.Receipt().BecameCurrent() || result.Receipt().PackagesChanged() != (phase != "unchanged") {
					t.Errorf("%s upload %d: status=%s current=%t changed=%t err=%v", phase, i, result.Status(), result.Receipt().BecameCurrent(), result.Receipt().PackagesChanged(), err)
				}
			})
		}
		ready.Wait()
		began := time.Now()
		close(start)
		done.Wait()
		elapsed := time.Since(began)
		if t.Failed() {
			return
		}

		// Client estimates: wait includes the lock statement round trip;
		// hold runs from its reply through the COMMIT reply. Report overlap
		// rather than assuming every simultaneous upload queued at the lock.
		peak := 0
		for i, s := range samples {
			if s.requested.IsZero() || s.acquired.Before(s.requested) || s.committed.Before(s.acquired) {
				t.Fatalf("%s upload %d: incomplete reconciliation lock or commit trace", phase, i)
			}
			pending := 0
			for _, other := range samples {
				if !other.requested.After(s.requested) && other.acquired.After(s.requested) {
					pending++
				}
			}
			peak = max(peak, pending)
			t.Logf("%s upload %d: lock wait=%s hold=%s", phase, i, s.acquired.Sub(s.requested), s.committed.Sub(s.acquired))
		}
		t.Logf("%s: %d devices, %d formulae and %d bytes each, burst=%s peak concurrent lock calls=%d", phase, devices, len(formulae), len(raw), elapsed, peak)

		var heads, rollups int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT
			(SELECT count(*) FROM device_homebrew_inventory_heads WHERE collected_at = $1),
			(SELECT count(*) FROM homebrew_inventory_package_rollups WHERE devices_installed = $2)`, collected, devices).Scan(&heads, &rollups)
		if err != nil || heads != devices || rollups != len(formulae) {
			t.Fatalf("%s: current heads=%d fully counted package rollups=%d err=%v", phase, heads, rollups, err)
		}
	}
}
