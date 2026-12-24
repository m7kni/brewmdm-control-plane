package mdmcommandsuite

import (
	"io/fs"
	"os"
	"strings"
	"sync"
	"testing"
	"testing/fstest"

	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// startMDMDeclarationSyncHarness returns a harness holding the current schema,
// built with BuildSQLOnly, on its own clone of the binary's template.
func startMDMDeclarationSyncHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	return testdb.StartWithSchema(t, mdmDeclarationSyncSource(t))
}

var (
	mdmDeclarationSyncSchemaOnce   sync.Once
	mdmDeclarationSyncSchemaSource appschema.Source
	mdmDeclarationSyncSchemaErr    error
)

// mdmDeclarationSyncSource is the current schema built with BuildSQLOnly.
func mdmDeclarationSyncSource(t *testing.T) appschema.Source {
	t.Helper()
	mdmDeclarationSyncSchemaOnce.Do(func() {
		entries, err := os.ReadDir("../../../../db/schema")
		if err != nil {
			mdmDeclarationSyncSchemaErr = err
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			contents, err := fs.ReadFile(os.DirFS("../../../../db/schema"), entry.Name())
			if err != nil {
				mdmDeclarationSyncSchemaErr = err
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: contents}
		}
		mdmDeclarationSyncSchemaSource, mdmDeclarationSyncSchemaErr = appschema.BuildSQLOnly(files)
	})
	if mdmDeclarationSyncSchemaErr != nil {
		t.Fatalf("build declaration sync schema: %v", mdmDeclarationSyncSchemaErr)
	}
	return mdmDeclarationSyncSchemaSource
}
