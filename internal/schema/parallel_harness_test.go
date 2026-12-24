package schema_test

import (
	"slices"
	"sync"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Bound parallel database work so PostgreSQL connections (max_connections=300,
// testPoolSize=8), tmpfs usage (4 GiB), and CPU contention stay well within the
// container's limits while exploiting multi-core runners.
var schemaDBSem = make(chan struct{}, 6)

var (
	cachedSchemaOnce sync.Once
	cachedSchema     appschema.Source
	cachedSchemaErr  error
)

// cachedSchemaSource loads and validates the embedded current schema and
// migration chain once per test binary, returning a copy whose Steps slice can
// be inspected or sliced independently by parallel callers.
func cachedSchemaSource() (appschema.Source, error) {
	cachedSchemaOnce.Do(func() {
		cachedSchema, cachedSchemaErr = dbschema.Source()
	})
	if cachedSchemaErr != nil {
		return appschema.Source{}, cachedSchemaErr
	}
	out := cachedSchema
	out.Steps = slices.Clone(cachedSchema.Steps)
	return out, nil
}

// currentSchemaCached loads the cached current schema or fails t.
func currentSchemaCached(t *testing.T) appschema.Source {
	t.Helper()
	out, err := cachedSchemaSource()
	if err != nil {
		t.Fatalf("load current schema: %v", err)
	}
	return out
}

// startEmptyParallel marks t parallel, acquires one concurrency slot, and
// returns an isolated empty database from testdb.StartEmpty. Registered
// cleanups run LIFO, so StartEmpty closes its pools and drops the cloned
// database before the slot is released.
//
// Tests that mutate cluster-wide PostgreSQL state (e.g. DROP ROLE in
// receipt_maintenance_migration_test.go) or assert tight wall-clock deadlines
// must stay serial on testdb.Start instead of calling this helper. Because
// internal/schema drops a role in a serial test, this package avoids
// testdb.StartWithSchema templates entirely.
func startEmptyParallel(t *testing.T) *testdb.Harness {
	t.Helper()
	t.Parallel()
	schemaDBSem <- struct{}{}
	t.Cleanup(func() { <-schemaDBSem })
	return testdb.StartEmpty(t)
}
