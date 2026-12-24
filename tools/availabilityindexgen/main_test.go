package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratorRefusesDuplicateKeysAndVerifiesItsOutput(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle","macos/arm64":"no-bottle"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "registry.v1")
	args := []string{"-out", out, "-built-at", "2026-11-01T00:00:00Z", "-source-as-of", "2026-11-01T00:00:00Z", "-generator-version", "test-1"}
	if err := run(append(args, "-input", bad)); err == nil {
		t.Fatal("duplicate cell key accepted")
	}
	if _, err := os.Stat(out); err == nil {
		t.Fatal("a registry was published from a refused input")
	}
	good := filepath.Join(dir, "good.json")
	if err := os.WriteFile(good, []byte(`{"entries":[{"kind":"cask","identity":"a","cells":{"macos/arm64":"bottle"}}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(append(args, "-input", good)); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-verify", out}); err != nil {
		t.Fatal(err)
	}
}
