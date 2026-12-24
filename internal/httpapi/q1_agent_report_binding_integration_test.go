package httpapi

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

var (
	q1SchemaOnce   sync.Once
	q1SchemaSource appschema.Source
	q1SchemaErr    error
)

// startQ1SchemaHarness returns a harness holding the current schema, built
// with Build, on its own clone of the binary's template.
func startQ1SchemaHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	q1SchemaOnce.Do(func() {
		entries, err := os.ReadDir("../../db/schema")
		if err != nil {
			q1SchemaErr = err
			return
		}
		files := fstest.MapFS{}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
				continue
			}
			raw, err := os.ReadFile("../../db/schema/" + entry.Name())
			if err != nil {
				q1SchemaErr = err
				return
			}
			files[entry.Name()] = &fstest.MapFile{Data: raw, Mode: fs.FileMode(0o600)}
		}
		q1SchemaSource, q1SchemaErr = appschema.Build(files)
	})
	if q1SchemaErr != nil {
		t.Fatal(q1SchemaErr)
	}
	return testdb.StartWithSchema(t, q1SchemaSource)
}
