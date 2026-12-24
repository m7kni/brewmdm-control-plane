package deviceread

import (
	"io/fs"
	"os"
	"sync"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// currentSchema is the schema under db/schema, built once for the package.
// Device reads join FileVault policy and custody projections as well as MDM
// facts, so tests use the real schema rather than a partial set with DDL shims.
var currentSchema = sync.OnceValues(func() (appschema.Source, error) {
	root := os.DirFS("../../../db/schema")
	names, err := fs.Glob(root, "*.sql")
	if err != nil {
		return appschema.Source{}, err
	}
	files := fstest.MapFS{}
	for _, name := range names {
		body, err := fs.ReadFile(root, name)
		if err != nil {
			return appschema.Source{}, err
		}
		files[name] = &fstest.MapFile{Data: body}
	}
	return appschema.Build(files)
})

// startDeviceReadHarness returns a harness holding the current schema on its
// own clone of the package's template.
func startDeviceReadHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	source, err := currentSchema()
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// StartHarness gives the contract tests in package deviceread_test the same
// harness, so that they share its schema.
func StartHarness(t *testing.T) *testdb.Harness { t.Helper(); return startDeviceReadHarness(t) }
