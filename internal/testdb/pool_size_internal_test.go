package testdb

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// TestPoolSizeIgnoresTheHostsCPUCount holds every pool the harness opens, for
// Start and for a clone, to one size on every host. pgx would otherwise size
// each from the host's CPU count.
func TestPoolSizeIgnoresTheHostsCPUCount(t *testing.T) {
	harness := Start(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for label, pool := range everyPool(ctx, t, harness) {
		if got := pool.Config().MaxConns; got != testPoolSize {
			t.Errorf("%s pool MaxConns = %d, want %d", label, got, testPoolSize)
		}
	}
	// The clone path builds its pools separately.
	clone := openClonePool(ctx, t, sharedCluster.adminURL, "brewmdm_test", applicationRole, sharedCluster.applicationPassword)
	if got := clone.Config().MaxConns; got != testPoolSize {
		t.Errorf("clone application pool MaxConns = %d, want %d", got, testPoolSize)
	}
}

// TestFullPoolsFitTheServer holds every connection every pool may open, plus a
// test's own copy of the application pool, at the same moment. A test that
// fills a harness pool to prove a bound relies on this.
func TestFullPoolsFitTheServer(t *testing.T) {
	harness := Start(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	pools := everyPool(ctx, t, harness)
	owned, err := pgxpool.NewWithConfig(ctx, harness.ApplicationPool().Config())
	if err != nil {
		t.Fatalf("open a copy of the application pool: %v", err)
	}
	t.Cleanup(owned.Close)
	pools["test's own application"] = owned

	var held []*pgxpool.Conn
	// A pool's Close waits for its connections, so they go back before cleanup.
	defer func() {
		for _, conn := range held {
			conn.Release()
		}
	}()
	for label, pool := range pools {
		for opened := range pool.Config().MaxConns {
			conn, err := pool.Acquire(ctx)
			if err != nil {
				t.Fatalf("%s pool opened %d of %d connections with %d held in all: %v", label, opened, pool.Config().MaxConns, len(held), err)
			}
			held = append(held, conn)
		}
	}
}

func everyPool(ctx context.Context, t *testing.T, harness *Harness) map[string]*pgxpool.Pool {
	t.Helper()
	templates.Lock()
	maintenance, err := maintenancePool(ctx, sharedCluster)
	templates.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	return map[string]*pgxpool.Pool{
		"admin":               harness.AdminPool(),
		"migration":           harness.MigrationPool(),
		"application":         harness.ApplicationPool(),
		"delivery":            harness.DeliveryPool(),
		"asset":               harness.AssetPool(),
		"receipt maintenance": harness.ReceiptMaintenancePool(),
		"maintenance":         maintenance,
	}
}
