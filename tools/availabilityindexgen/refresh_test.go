package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefreshRefusesShortListsAndReproducesTheRegistry(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "registry.v1")
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(path) // #nosec G304 -- private test directory.
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	formulae := func(count int) []byte {
		return bytes.ReplaceAll(statementsWith(count), []byte(`"cask"`), []byte(`"formula"`))
	}
	formula := write("formula.json", formulae(6000))
	cask := write("cask.json", statementsWith(6000))
	args := []string{"-refresh", "-out", out, "-source-as-of", "2026-11-01T00:00:00Z", "-generator-version", "test-1", "-input", formula, "-input", cask}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	registry, digest := read(out), read(out+".sha256")
	checkUnchanged := func() {
		t.Helper()
		if !bytes.Equal(read(out), registry) || !bytes.Equal(read(out+".sha256"), digest) {
			t.Fatal("registry or digest changed")
		}
	}
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	checkUnchanged()
	for _, tc := range []struct {
		kind            string
		formulae, casks int
	}{
		{"formula", 0, 6000},
		{"formula", 4999, 9000},
		{"cask", 9000, 4999},
	} {
		write("formula.json", formulae(tc.formulae))
		write("cask.json", statementsWith(tc.casks))
		if err := run(args); err == nil || !strings.Contains(err.Error(), tc.kind) || !strings.Contains(err.Error(), "5000") {
			t.Errorf("short %s feed: got %v, want the package kind and minimum", tc.kind, err)
		}
		checkUnchanged()
	}
}
