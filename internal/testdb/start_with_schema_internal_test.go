package testdb

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// TestStartWithSchemaRefusesAPackageWithoutMain gives StartWithSchema the same
// missing-hook refusal Start has.
func TestStartWithSchemaRefusesAPackageWithoutMain(t *testing.T) {
	resetClusterFault(t)
	mainInstalled.Store(false)
	t.Cleanup(func() { mainInstalled.Store(true) })

	got := runRecorded(t, func(tb testing.TB) { StartWithSchema(tb, appschema.Source{}) })
	if !strings.Contains(got, "testdb.StartWithSchema without testdb.Main") || !strings.Contains(got, "func TestMain(m *testing.M) { testdb.Main(m) }") {
		t.Fatalf("StartWithSchema without Main = %q, want the missing-hook refusal", got)
	}
}

// TestStartWithSchemaFailsAtOnceAfterALatchedFault gives StartWithSchema the
// same fail-fast latch Start has. The test needs no Docker.
func TestStartWithSchemaFailsAtOnceAfterALatchedFault(t *testing.T) {
	resetClusterFault(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	runRecorded(t, func(tb testing.TB) { openPool(ctx, tb, deadURL, "", "") })
	if latchedClusterFault() == nil {
		t.Fatal("an unanswered admin ping did not latch the cluster fault")
	}

	began := time.Now()
	got := runRecorded(t, func(tb testing.TB) { StartWithSchema(tb, appschema.Source{}) })
	if !strings.HasPrefix(got, databaseStopped+" during an earlier test") || !strings.Contains(got, "ping test pool for admin") {
		t.Fatalf("StartWithSchema after a latched fault = %q, want the latched cause", got)
	}
	if elapsed := time.Since(began); elapsed > 2*time.Second {
		t.Fatalf("StartWithSchema after a latched fault took %v; it must fail without waiting", elapsed)
	}
}

// TestCloneAdminPingFailureDoesNotLatch keeps a clone's own pools out of the
// cluster fault: a clone that cannot be reached is that test's failure, not a
// dead cluster for the rest of the binary.
func TestCloneAdminPingFailureDoesNotLatch(t *testing.T) {
	resetClusterFault(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	got := runRecorded(t, func(tb testing.TB) { openClonePool(ctx, tb, deadURL, "brewmdm_c_0", "", "") })
	if !strings.Contains(got, "ping test pool for admin on brewmdm_c_0") {
		t.Fatalf("clone admin ping failure = %q", got)
	}
	if fault := latchedClusterFault(); fault != nil {
		t.Fatalf("a clone admin pool failure latched the cluster fault: %v", fault)
	}
}

// TestUnansweredMaintenancePingLatchesTheClusterFault keeps StartWithSchema
// failing fast on a dead cluster: its maintenance ping is what Start's admin
// ping is to Start.
func TestUnansweredMaintenancePingLatchesTheClusterFault(t *testing.T) {
	resetClusterFault(t)
	dead, err := pgxpool.New(context.Background(), deadURL)
	if err != nil {
		t.Fatal(err)
	}
	templates.Lock()
	previous := templates.maintenance
	templates.maintenance = dead
	templates.Unlock()
	t.Cleanup(func() {
		templates.Lock()
		templates.maintenance = previous
		templates.Unlock()
		dead.Close()
	})

	got := runRecorded(t, func(tb testing.TB) { StartWithSchema(tb, appschema.Source{}) })
	if !strings.HasPrefix(got, databaseStopped+": ping PostgreSQL maintenance pool") {
		t.Fatalf("StartWithSchema with an unanswered maintenance ping = %q, want the stopped-database label", got)
	}
	if latchedClusterFault() == nil {
		t.Fatal("an unanswered maintenance ping did not latch the cluster fault")
	}
}

// An empty template1 clone has no dependency tree to drop. Observe admission
// directly so a slow cluster cannot change this result.
func TestStartEmptyDoesNotQueueBehindCascadingDrops(t *testing.T) {
	old := resetDrop
	resetDrop = make(chan struct{})
	stop, done := make(chan struct{}), make(chan struct{})
	defer func() {
		close(stop)
		<-done
		resetDrop = old
	}()
	go func() {
		defer close(done)
		select {
		case <-resetDrop:
			t.Error("empty clone queued for a cascading drop")
			resetDrop <- struct{}{}
		case <-stop:
		}
	}()
	StartEmpty(t)
}
