package main

import (
	"io/fs"
	"os"
	"testing"
	"testing/fstest"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// startLedgerSchemaHarness returns a harness holding db/schema.Source(), the
// current schema with its migration ledger, on its own clone of the binary's
// template.
func startLedgerSchemaHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// startFragmentSchemaHarness returns a harness holding every db/schema
// fragment built without the migration ledger, on its own clone of the
// binary's template.
func startFragmentSchemaHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	root := os.DirFS("../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	files := fstest.MapFS{}
	for _, name := range names {
		raw, err := fs.ReadFile(root, name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}
