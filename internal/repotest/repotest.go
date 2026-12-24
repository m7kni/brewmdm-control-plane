// Package repotest locates the repository root for tests that read committed
// fixtures from outside their own package.
//
// Under -trimpath, runtime.Caller(0) returns a module-relative path such as
// github.com/m7kni/brewmdm-control-plane/internal/httpapi/x_test.go, so a test
// that derives a filesystem path from it reads nothing. go test runs each test
// binary with its working directory set to the package directory, which is a
// real path whatever the build flags, so the root is found by walking up from
// there to the directory holding go.mod.
package repotest

import (
	"os"
	"path/filepath"
	"testing"
)

// Root returns the absolute path of the directory holding the module's go.mod.
func Root(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("locate repository root: %v", err)
	}
	for {
		info, err := os.Stat(filepath.Join(dir, "go.mod"))
		if err == nil && info.Mode().IsRegular() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("locate repository root: no go.mod above %s", dir)
		}
		dir = parent
	}
}
