package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// A real PostgreSQL ErrorResponse on an ordinary serving connection must
// trigger a single actionable warning without another database write.
func TestRunningPoolReportsDiskFullOnce(t *testing.T) {
	h := startLedgerSchemaHarness(t)
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, nil))
	ctx := obs.WithLogger(t.Context(), logger)
	pool, closePool, err := openPool(ctx, h.ApplicationPool().Config().ConnString(), obs.DatabaseApplication)
	if err != nil {
		t.Fatal(err)
	}
	defer closePool()
	if _, err := pool.Exec(ctx, "SELECT 1/0"); err == nil || output.Len() != 0 {
		t.Fatalf("other failure: %v, %s", err, output.String())
	}
	for range 2 {
		_, err := pool.Exec(ctx, `DO $$ BEGIN RAISE SQLSTATE '53100' USING MESSAGE = 'private-database-path'; END $$`)
		if err == nil || !strings.Contains(err.Error(), "53100") {
			t.Fatalf("missing disk-full response: %v", err)
		}
	}
	if _, err := pool.Exec(ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if text := output.String(); strings.Count(text, "PostgreSQL reported a full disk") != 1 || !strings.Contains(text, "data and WAL") || strings.Contains(text, "private-database-path") {
		t.Fatalf("want one safe recovery instruction, got %q", text)
	}
}
