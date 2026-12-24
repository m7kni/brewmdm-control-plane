package report

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReportContentDoesNotDependOnAuditOrObservability(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		if filepath.Ext(name) != ".go" {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 {
			t.Fatalf("refusing to inspect symlink %q", name)
		}
		path := filepath.Clean(filepath.Join(".", name))
		relative, err := filepath.Rel(".", path)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			t.Fatalf("unsafe report source path %q", path)
		}
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		contents, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		content := string(contents)
		for _, forbidden := range []string{"internal/audit", "internal/obs", "audit_events", "otel"} {
			if strings.Contains(content, forbidden) {
				t.Fatalf("%s contains forbidden report-content dependency %q", name, forbidden)
			}
		}
	}
}
