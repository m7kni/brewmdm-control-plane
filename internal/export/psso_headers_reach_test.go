package export

import (
	"io/fs"
	"os"
	"strings"
	"testing"
)

// #1106. Materialized exports hold package and policy facts only. They stay
// clear of PlatformSSO.AdditionalHTTPHeaders by never reading a table that
// stores a declaration or profile payload. An export that starts to must mask
// through the auditexport list first.
func TestMaterializedExportsNeverReadConfigurationPayloads(t *testing.T) {
	root := os.DirFS(".")
	sources, err := fs.Glob(root, "*.go")
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, path := range sources {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		source, err := fs.ReadFile(root, path)
		if err != nil {
			t.Fatal(err)
		}
		read++
		for _, table := range []string{"mdm_declaration_revisions", "mdm_profiles", "mdm_profile_documents", "raw_profile"} {
			if strings.Contains(string(source), table) {
				t.Errorf("%s reads %s, which can hold header values", path, table)
			}
		}
	}
	if read == 0 {
		t.Fatal("no export source was read")
	}
}
