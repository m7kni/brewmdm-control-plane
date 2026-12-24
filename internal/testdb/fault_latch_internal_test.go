package testdb

import (
	"context"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fatalRecorder is a testing.TB whose Fatalf records the message and stops the
// calling goroutine, so a harness failure can be observed without failing the
// test that provoked it. Everything else goes to the real test.
type fatalRecorder struct {
	*testing.T
	fatal string
}

func (r *fatalRecorder) Helper() {}

func (r *fatalRecorder) Fatalf(format string, args ...any) {
	r.fatal = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// runRecorded runs body against a fatalRecorder and returns the Fatalf message
// it ended with, or "" when it returned normally.
func runRecorded(t *testing.T, body func(testing.TB)) string {
	t.Helper()
	recorder := &fatalRecorder{T: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		body(recorder)
	}()
	<-done
	return recorder.fatal
}

// deadURL names a port nothing listens on, so a ping is refused at once.
const deadURL = "postgres://postgres@127.0.0.1:1/brewmdm_test?sslmode=disable&connect_timeout=5"

func resetClusterFault(t *testing.T) {
	t.Helper()
	clusterFaultMu.Lock()
	clusterFault = nil
	clusterFaultMu.Unlock()
	t.Cleanup(func() {
		clusterFaultMu.Lock()
		clusterFault = nil
		clusterFaultMu.Unlock()
	})
}

// TestUnansweredAdminPingFailsLaterStartsAtOnce pins the fail-fast latch: once
// the cluster has not answered an admin ping, the next Start fails immediately
// with that cause and an infrastructure label, without booting or waiting on a
// container. The test needs no Docker.
func TestUnansweredAdminPingFailsLaterStartsAtOnce(t *testing.T) {
	resetClusterFault(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ping := runRecorded(t, func(tb testing.TB) { openPool(ctx, tb, deadURL, "", "") })
	if !strings.HasPrefix(ping, databaseStopped+": ping test pool for admin") {
		t.Fatalf("admin ping failure = %q, want the stopped-database label", ping)
	}
	if latchedClusterFault() == nil {
		t.Fatal("an unanswered admin ping did not latch the cluster fault")
	}

	began := time.Now()
	start := runRecorded(t, func(tb testing.TB) { Start(tb) })
	if !strings.HasPrefix(start, databaseStopped+" during an earlier test") || !strings.Contains(start, "ping test pool for admin") {
		t.Fatalf("Start after a latched fault = %q, want the latched cause", start)
	}
	if elapsed := time.Since(began); elapsed > 2*time.Second {
		t.Fatalf("Start after a latched fault took %v; it must fail without waiting", elapsed)
	}
}

// TestRolePoolPingFailureDoesNotLatch keeps the latch to the admin ping: a role
// pool can fail because of what the code under test did to its role, which is a
// per-test red, not a dead container.
func TestRolePoolPingFailureDoesNotLatch(t *testing.T) {
	resetClusterFault(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ping := runRecorded(t, func(tb testing.TB) { openPool(ctx, tb, deadURL, applicationRole, "") })
	if !strings.HasPrefix(ping, "ping test pool for "+applicationRole) {
		t.Fatalf("role ping failure = %q", ping)
	}
	if fault := latchedClusterFault(); fault != nil {
		t.Fatalf("a role pool failure latched the cluster fault: %v", fault)
	}
}

// TestStartRefusesAPackageWithoutMain keeps the TestMain hook from being
// forgotten: without Main nothing stops the shared container when the binary
// exits, so Start fails at once and names the fix.
func TestStartRefusesAPackageWithoutMain(t *testing.T) {
	resetClusterFault(t)
	mainInstalled.Store(false)
	t.Cleanup(func() { mainInstalled.Store(true) })

	got := runRecorded(t, func(tb testing.TB) { Start(tb) })
	if !strings.Contains(got, "testdb.Start without testdb.Main") || !strings.Contains(got, "func TestMain(m *testing.M) { testdb.Main(m) }") {
		t.Fatalf("Start without Main = %q, want the missing-hook refusal", got)
	}
}
