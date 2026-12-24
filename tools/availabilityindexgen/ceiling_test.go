package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
)

func statementsWith(count int) []byte {
	var b strings.Builder
	b.WriteString(`{"entries":[`)
	for i := range count {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"kind":"cask","identity":"p%07d","cells":{"macos/arm64":"bottle"}}`, i)
	}
	b.WriteString(`]}`)
	return []byte(b.String())
}

func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdout
	os.Stdout = write
	runErr := fn()
	os.Stdout = saved
	_ = write.Close()
	out, err := io.ReadAll(read)
	if err != nil {
		t.Fatal(err)
	}
	return string(out), runErr
}

func TestGeneratorPrintsEntryCountAndExactBytes(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "in.json")
	if err := os.WriteFile(input, statementsWith(3), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "registry.v1")
	args := []string{"-out", out, "-built-at", "2026-11-01T00:00:00Z", "-source-as-of", "2026-11-01T00:00:00Z", "-generator-version", "test-1", "-input", input}
	printed, err := captureStdout(t, func() error { return run(args) })
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out) // #nosec G304 -- out is a path inside this test's own temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	limits, err := availabilityindex.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	registry, err := availabilityindex.Parse(raw, limits)
	if err != nil {
		t.Fatal(err)
	}
	want := "entries=3 bytes=" + strconv.Itoa(len(raw)) + " sha256=" + registry.Digest() + "\n"
	if printed != want {
		t.Fatalf("printed %q, want %q", printed, want)
	}
}

func TestGeneratorFailsOneEntryOverTheCeilingWithoutTruncating(t *testing.T) {
	limits, err := availabilityindex.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	ceiling := int(limits.MaxEntries) // #nosec G115 -- the limits reader bounds the ceiling far below MaxInt32.
	dir := t.TempDir()
	args := func(input, out string) []string {
		return []string{"-out", out, "-built-at", "2026-11-01T00:00:00Z", "-source-as-of", "2026-11-01T00:00:00Z", "-generator-version", "test-1", "-input", input}
	}
	exact := filepath.Join(dir, "exact.json")
	if err := os.WriteFile(exact, statementsWith(ceiling), 0o600); err != nil {
		t.Fatal(err)
	}
	exactOut := filepath.Join(dir, "exact.v1")
	printed, err := captureStdout(t, func() error { return run(args(exact, exactOut)) })
	if err != nil {
		t.Fatalf("exactly the ceiling refused: %v", err)
	}
	if !strings.HasPrefix(printed, "entries="+strconv.Itoa(ceiling)+" ") {
		t.Fatalf("ceiling build kept %q, want every entry", printed)
	}
	over := filepath.Join(dir, "over.json")
	if err := os.WriteFile(over, statementsWith(ceiling+1), 0o600); err != nil {
		t.Fatal(err)
	}
	overOut := filepath.Join(dir, "over.v1")
	err = run(args(over, overOut))
	if !errors.Is(err, availabilityindex.ErrCeilingEntries) {
		t.Fatalf("one entry over: %v, want ErrCeilingEntries", err)
	}
	for _, path := range []string{overOut, overOut + ".sha256"} {
		if _, statErr := os.Stat(path); statErr == nil {
			t.Fatalf("%s written from an over-ceiling build: truncation", path)
		}
	}
}
