package main

import (
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/nodes"
)

func TestDependencyReadinessRejectsReadOnlyDatabase(t *testing.T) {
	h := startLedgerSchemaHarness(t)
	ctx := t.Context()
	cfg := h.ApplicationPool().Config()
	cfg.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := (databaseReadiness{pool: pool}).Ready(ctx); !errors.Is(err, nodes.ErrReadOnly) {
		t.Fatalf("read-only dependency returned %v, want ErrReadOnly", err)
	}
	if err := (databaseReadiness{pool: h.ApplicationPool()}).Ready(ctx); err != nil {
		t.Fatalf("writable dependency: %v", err)
	}
}
