package mdmcommandsuite

import (
	"sync"
	"testing"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

var (
	ledgerSchemaOnce   sync.Once
	ledgerSchemaSource appschema.Source
	ledgerSchemaErr    error
)

// startLedgerSchemaHarness returns a harness holding db/schema.Source(), the
// current schema with its migration ledger, on its own clone of the binary's
// template.
func startLedgerSchemaHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	ledgerSchemaOnce.Do(func() {
		ledgerSchemaSource, ledgerSchemaErr = dbschema.Source()
	})
	if ledgerSchemaErr != nil {
		t.Fatal(ledgerSchemaErr)
	}
	return testdb.StartWithSchema(t, ledgerSchemaSource)
}
