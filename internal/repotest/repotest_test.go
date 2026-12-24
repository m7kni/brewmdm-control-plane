package repotest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRootHoldsGoModAndThisPackage(t *testing.T) {
	root := Root(t)
	if !filepath.IsAbs(root) {
		t.Fatalf("Root() = %q, want an absolute path", root)
	}
	for _, rel := range []string{"go.mod", filepath.Join("internal", "repotest", "repotest.go")} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			t.Fatalf("Root() = %q does not hold %s: %v", root, rel, err)
		}
	}
}
