package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the publisher's recipe with a real generator and no network. Only
// the signed feed converter is replaced, at its statement-file boundary.
func TestReleaseAvailabilityFallback(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil { // #nosec G703 -- fixed fixture names under t.TempDir.
			t.Fatal(err)
		}
	}
	read := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- private fixture directory.
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	recipe, err := os.ReadFile("../../justfile")
	if err != nil {
		t.Fatal(err)
	}
	write("justfile", recipe)
	build := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(dir, "generator"), ".") // #nosec G204 -- the only path is the private test output.
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build generator: %v %s", err, output)
	}
	write("go", []byte(`#!/bin/bash
set -eu
case "$2" in
  ./tools/availabilityfeeds)
    if [ "$FEED" = unavailable ]; then exit 1; fi
    cp formula.json cask.json source-as-of "$4/"
    ;;
  ./tools/availabilityindexgen) exec ./generator "${@:3}" ;;
  *) exit 2 ;;
esac
`))
	if err := os.Chmod(filepath.Join(dir, "go"), 0o700); err != nil { // #nosec G302 -- executable test stub in t.TempDir.
		t.Fatal(err)
	}
	const registry = "internal/availabilityindex/embedded/registry.v1"
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, registry)), 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	write("formula.json", bytes.ReplaceAll(statementsWith(5000), []byte(`"cask"`), []byte(`"formula"`)))
	write("cask.json", statementsWith(5000))
	write("source-as-of", []byte(now.Format(time.RFC3339)))
	for _, tc := range []struct {
		name, feed                              string
		age                                     time.Duration
		short, corrupt, wantError, wantFallback bool
	}{
		{name: "fresh feeds replace stale checkout", feed: "current", age: 31 * 24 * time.Hour},
		{name: "network failure keeps good checkout", feed: "unavailable", age: 29 * 24 * time.Hour, wantFallback: true},
		{name: "incomplete feed keeps good checkout", feed: "short", age: time.Hour, wantFallback: true},
		{name: "stale checkout", feed: "unavailable", age: 30 * 24 * time.Hour, wantError: true},
		{name: "short checkout", feed: "unavailable", age: time.Hour, short: true, wantError: true},
		{name: "bad digest", feed: "unavailable", age: time.Hour, corrupt: true, wantError: true},
		{name: "future checkout", feed: "unavailable", age: -time.Hour, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stamp := now.Add(-tc.age).Format(time.RFC3339)
			write("cask.json", statementsWith(5000))
			if tc.short {
				write("cask.json", statementsWith(1))
			}
			if err := run([]string{"-out", filepath.Join(dir, registry), "-built-at", stamp, "-source-as-of", stamp, "-generator-version", "fixture", "-input", filepath.Join(dir, "formula.json"), "-input", filepath.Join(dir, "cask.json")}); err != nil {
				t.Fatal(err)
			}
			if tc.corrupt {
				write(registry+".sha256", []byte("wrong"))
			}
			if tc.feed == "short" {
				write("cask.json", statementsWith(1))
			}
			before, sidecar := read(registry), read(registry+".sha256")
			write("summary", nil)
			cmd := exec.CommandContext(t.Context(), "just", "availability-index-refresh", "release")
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "GOFLAGS=", "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"), "FEED="+tc.feed)
			output, err := cmd.CombinedOutput()
			if (err != nil) != tc.wantError {
				t.Fatalf("refresh: %v %s", err, output)
			}
			if tc.wantError && !strings.Contains(string(output), "snapshot") {
				t.Fatalf("missing fallback refusal: %s", output)
			}
			if got := string(read("summary")); strings.Contains(got, "Warning") != tc.wantFallback {
				t.Errorf("unexpected summary %q", got)
			}
			if tc.feed == "current" {
				if !bytes.Contains(read(registry), []byte(now.Format(time.RFC3339))) {
					t.Fatal("fresh data missing")
				}
			} else if !bytes.Equal(before, read(registry)) || !bytes.Equal(sidecar, read(registry+".sha256")) {
				t.Fatal("failed refresh changed the snapshot")
			}
		})
	}
}
