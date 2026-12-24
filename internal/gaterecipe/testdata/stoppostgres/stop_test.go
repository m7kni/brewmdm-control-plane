// Package stoppostgres is a disposable gate proof, never part of go test ./....
package stoppostgres

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/testcontainers/testcontainers-go"
)

func TestMain(m *testing.M) { testdb.Main(m) }

func TestInterruptedPostgres(t *testing.T) {
	dir := os.Getenv("GATESTOP_DB_DIR")
	if dir == "" || os.Getenv("TESTCONTAINERS_RYUK_DISABLED") != "true" {
		t.Fatal("run with the disposable gate stop proof driver")
	}
	session := testcontainers.GenericLabels()["org.testcontainers.sessionId"]
	if session == "" {
		t.Fatal("missing testcontainers session identity")
	}
	mark := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil { // #nosec G703 -- the driver's private temp directory.
			t.Fatal(err)
		}
	}
	mark("session", session)
	if _, err := os.Stat(filepath.Join(dir, "abort")); err == nil {
		return
	}
	harness := testdb.Start(t)
	if err := harness.AdminPool().Ping(t.Context()); err != nil {
		t.Fatal("PostgreSQL did not answer after startup")
	}
	mark("ready", "PostgreSQL ready")
	closed := false
	deadline := time.Now().Add(4 * time.Minute)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(dir, "abort")); err == nil {
			return // Red-arm cleanup after the parent has observed the leak.
		}
		if !closed {
			if _, err := os.Stat(filepath.Join(dir, "read-end-closed")); err == nil {
				if _, err := fmt.Fprintln(os.Stderr, "synthetic closed-stderr witness"); !errors.Is(err, syscall.EPIPE) {
					t.Fatalf("write to closed stderr: want EPIPE, got %v", err)
				}
				mark("epipe", "EPIPE")
				closed = true
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("the gate never interrupted the test binary")
}
