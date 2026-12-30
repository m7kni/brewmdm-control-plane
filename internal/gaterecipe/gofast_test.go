package gaterecipe

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/repotest"
)

// The fast set: just test-go-scope decides what a change needs, just test-go-fast runs it, and the
// guard tests in go-guard-tests.txt run whatever the change. These tests drive the real recipes in a
// throwaway module with a stub go test, so the selection is the production one.

// stubScopeGo records every go test call. For a -run list it prints a PASS line per name, except
// the one named by STUB_GUARD_MISSING, as a renamed or skipped test would leave it.
const stubScopeGo = `#!/usr/bin/env bash
if [ "$1" = test ]; then
    echo "$*" >> "$STUB_LOG"
    case "$2" in
        */internal/schema) printf '%s\t%s\n' "$(pwd -P)" "$*" >> "$STUB_LOG.schema" ;;
    esac
    [ -z "${GATE_GO_PACKAGES_FILE:-}" ] || echo "$*" >> "$STUB_LOG.leak"
    prev=""
    for a in "$@"; do
        if [ "$prev" = -run ]; then
            names="${a#^(}"; names="${names%)\$}"
            IFS='|' read -r -a each <<<"$names"
            for n in "${each[@]}"; do
                [ "$n" = "${STUB_GUARD_MISSING:-}" ] || echo "--- PASS: $n (0.00s)"
            done
        fi
        prev="$a"
    done
    [ -z "${STUB_FAIL:-}" ] || { echo "FAIL stub"; exit 1; }
    exit 0
fi
exec "$REAL_GO" "$@"
`

const scopeGuards = "# fixture guards\ninternal/unrelated TestGuardOne race\ninternal/p1 TestGuardTwo race\n"

func newScopeFixture(t *testing.T, weights map[string]float64) *fastFixture {
	t.Helper()
	f := newFastFixture(t, weights, true)
	f.put(t, "internal/gaterecipe/go-guard-tests.txt", scopeGuards)
	f.put(t, "internal/gaterecipe/race-repo-readers.txt", "# fixture readers\n"+pkg("internal/p2")+"\n"+pkg("internal/p3")+"\n")
	f.put(t, "internal/mdm/checkin/testdata/shards/shard-1.txt", "TestCheckin\n")
	f.put(t, "internal/httpapi/httpapi_test.go", `package httpapi
import "testing"
func TestHTTPAPIAlpha(t *testing.T) {}
func TestHTTPAPIBeta(t *testing.T) {}
func TestHTTPAPIGamma(t *testing.T) {}
func TestHTTPAPIDelta(t *testing.T) {}
`)
	f.git(t, "add", "-A")
	f.git(t, "commit", "-q", "-m", "fixture lists")
	f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
	return f
}

type scopeRun struct {
	output   string
	err      error
	mode     string
	packages []string
	tests    []string
	schema   []string
	leaked   string
}

func runScopeRecipe(t *testing.T, f *fastFixture, recipe string, env ...string) scopeRun {
	t.Helper()
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatalf("just is required to check the gate recipes: %v", err)
	}
	realGo, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	justfile, err := filepath.Abs(filepath.Join(repoRoot, "justfile"))
	if err != nil {
		t.Fatal(err)
	}
	stubDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubDir, "go"), []byte(stubScopeGo), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	log := filepath.Join(stubDir, "tests.log")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	args := append([]string{"--justfile", justfile, "--working-directory", f.dir, "--no-deps"}, strings.Fields(recipe)...)
	cmd := exec.CommandContext(ctx, realJust, args...) // #nosec G204 -- fixed program; test-controlled arguments.
	cmd.Env = append(recipeEnv("PATH=", "STUB_", "GATE_TEST_P=", "GO_TEST_TIMEOUT=", "GO_FAST_BASE=", "GATE_GO_PACKAGES_FILE=", "GATE_FAIL_FAST="),
		"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL_GO="+realGo, "STUB_LOG="+log, "GOTOOLCHAIN=local", "GOPROXY=off")
	cmd.Env = append(cmd.Env, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("recipe exceeded its bound: %v\n%s", ctx.Err(), out.String())
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	run := scopeRun{output: out.String(), err: err}
	for _, line := range strings.Split(run.output, "\n") {
		if m, ok := strings.CutPrefix(line, "mode "); ok {
			run.mode = m
		}
		if p, ok := strings.CutPrefix(line, "package "); ok {
			run.packages = append(run.packages, p)
		}
	}
	raw, _ := os.ReadFile(log) // #nosec G304 -- stub-owned test temp file.
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line != "" {
			run.tests = append(run.tests, line)
		}
	}
	schema, _ := os.ReadFile(log + ".schema") // #nosec G304 -- stub-owned test temp file.
	if len(schema) != 0 {
		run.schema = strings.Split(strings.TrimSpace(string(schema)), "\n")
	}
	leaked, _ := os.ReadFile(log + ".leak") // #nosec G304 -- stub-owned test temp file.
	run.leaked = strings.TrimSpace(string(leaked))
	return run
}

func (r scopeRun) wantSchemaShardsIn(t *testing.T, dir, timeout string) {
	t.Helper()
	wantDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	for i, line := range r.schema {
		cwd, call, _ := strings.Cut(line, "\t")
		if cwd != wantDir {
			t.Errorf("schema invocation %d ran in %q, want %q", i+1, cwd, wantDir)
		}
		calls = append(calls, call)
	}
	var got []string
	for _, s := range completeSchemaSelectors(t, calls, timeout) {
		if s.skip {
			got = append(got, s.names...)
		}
	}
	if len(got) == 0 || len(got) >= len(schemaFixtureTests) {
		t.Errorf("schema selectors name %v, want all but the last part's of %v", got, schemaFixtureTests)
	}
	for _, name := range got {
		if !slices.Contains(schemaFixtureTests, name) {
			t.Errorf("schema selector names %s, which is not in the fixture", name)
		}
	}
}

func (r scopeRun) wantTargeted(t *testing.T, names ...string) {
	t.Helper()
	r.wantMode(t, "targeted", names...)
}

func (r scopeRun) wantMode(t *testing.T, mode string, names ...string) {
	t.Helper()
	if r.err != nil || r.mode != mode {
		t.Fatalf("mode %q, err %v, want %s\n%s", r.mode, r.err, mode, r.output)
	}
	want := make([]string, 0, len(names))
	for _, n := range names {
		want = append(want, pkg(n))
	}
	if !equalSets(r.packages, want) {
		t.Errorf("selected %v, want %v\n%s", r.packages, want, r.output)
	}
}

func (r scopeRun) wantFull(t *testing.T, why string) {
	t.Helper()
	if r.err != nil || r.mode != "full" {
		t.Fatalf("mode %q, err %v, want full\n%s", r.mode, r.err, r.output)
	}
	if !strings.Contains(r.output, why) {
		t.Errorf("output does not say why the whole suite runs (want %q)\n%s", why, r.output)
	}
}

func TestGoFastScopeSelectsChangedPackagesAndDirectImporters(t *testing.T) {
	t.Parallel()
	t.Run("a changed package and its direct importers, through test imports, and not further", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/leaf", "internal/mid", "internal/xtest", "internal/testonly")
	})
	t.Run("a committed change on the branch counts", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "change")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/unrelated")
	})
	t.Run("a data file selects the package that holds it", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/test data/seed.txt", "changed\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/leaf", "internal/mid", "internal/xtest", "internal/testonly")
	})
	t.Run("a *_test.go-only change selects only that package, not its direct importers", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/leaf_test.go", "package leaf\n\nimport \"testing\"\n\nfunc TestLeaf(t *testing.T) {}\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/leaf")
	})
	t.Run("a *_test.go change beside a production change in the same package still selects direct importers", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/leaf_test.go", "package leaf\n\nimport \"testing\"\n\nfunc TestLeaf(t *testing.T) {}\n")
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/leaf", "internal/mid", "internal/xtest", "internal/testonly")
	})
	t.Run("a *_test.go file inside testdata is treated as testdata, not a package test file", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/testdata/sample_test.go", "package fixture\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/leaf", "internal/mid", "internal/xtest", "internal/testonly")
	})
	t.Run("a *_test.go-only change beside an unrelated Go or repo-reader change does not pull in its importers", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/leaf_test.go", "package leaf\n\nimport \"testing\"\n\nfunc TestLeaf(t *testing.T) {}\n")
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		f.put(t, "README.md", "changed\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/leaf", "internal/unrelated", "internal/p2", "internal/p3")
	})
	t.Run("a change outside the Go tree selects the repository readers", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "README.md", "changed\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/p2", "internal/p3")
	})
	t.Run("a Go change beside a change outside the Go tree selects both", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "README.md", "changed\n")
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/unrelated", "internal/p2", "internal/p3")
	})
	t.Run("a query change alone is targeted: its regenerated store package is in the diff", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "db/queries/q.sql", "select 1;\n")
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/unrelated", "internal/p2", "internal/p3")
	})
	t.Run("no change selects nothing, and the guards still run", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t)
	})
	t.Run("an explicit base is the change set", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		base := strings.TrimSpace(f.output(t, "rev-parse", "HEAD"))
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "change")
		f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
		runScopeRecipe(t, f, "test-go-scope", "GO_FAST_BASE="+base).wantTargeted(t, "internal/unrelated")
	})
}

func TestGoFastScopeFallsBackToTheFullSuite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, path, body, why string }{
		{"a go.mod directive other than require or replace", "go.mod", "module " + modulePath + "\n\ngo 1.22\n", "go.mod changes a directive"},
		{"sqlc.yaml", "sqlc.yaml", "version: 2\n", "sqlc.yaml"},
		{"go.work", "go.work", "go 1.21\n\nuse .\n", "go.work"},
		{"a file under the Go tree in no package", "internal/gone/x.txt", "x\n", "internal/gone/x.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newScopeFixture(t, smallWeights)
			f.put(t, tc.path, tc.body)
			runScopeRecipe(t, f, "test-go-scope").wantFull(t, tc.why)
		})
	}
	t.Run("no merge base", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.git(t, "update-ref", "-d", "refs/remotes/origin/main")
		runScopeRecipe(t, f, "test-go-scope").wantFull(t, "merge base")
	})
	t.Run("a base that is not a commit", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		runScopeRecipe(t, f, "test-go-scope", "GO_FAST_BASE=UNKNOWN").wantFull(t, "UNKNOWN")
	})
	t.Run("an unlistable Go package graph", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		f.put(t, "internal/broken/a.go", "package a\n")
		f.put(t, "internal/broken/b.go", "package b\n")
		runScopeRecipe(t, f, "test-go-scope").wantFull(t, "package graph")
	})
	t.Run("a stale repository readers list", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/gaterecipe/race-repo-readers.txt", pkg("internal/gone")+"\n")
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "stale list")
		f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
		f.put(t, "README.md", "changed\n")
		runScopeRecipe(t, f, "test-go-scope").wantFull(t, "race-repo-readers")
	})
}

// schemaFixtureTests are the fixture's internal/schema tests, more than the recipe has parts.
var schemaFixtureTests = []string{
	"TestFixtureA", "TestFixtureB", "TestFixtureC", "TestFixtureD", "TestFixtureE", "TestFixtureF", "TestFixtureG", "TestFixtureH", "TestFixtureI",
}

// newSchemaFixture adds the schema set's packages, laid out as in the repository, and the
// repository's own race-schema-set.txt. internal/testdb imports db/schema as most database tests
// do, so it is the direct importer a schema change must not drag in.
func newSchemaFixture(t *testing.T) *fastFixture {
	t.Helper()
	f := newScopeFixture(t, smallWeights)
	set, err := os.ReadFile(filepath.Join(repoRoot, "internal/gaterecipe/race-schema-set.txt")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, "internal/gaterecipe/race-schema-set.txt", string(set))
	imports := func(paths ...string) string {
		var b strings.Builder
		for _, p := range paths {
			b.WriteString("import _ \"" + modulePath + "/" + p + "\"\n")
		}
		return b.String()
	}
	var fixtureTests string
	for _, name := range schemaFixtureTests {
		fixtureTests += "\nfunc " + name + "(t *testing.T) {}\n"
	}
	for path, body := range map[string]string{
		"db/schema/embed.go":                                           "package schema\n",
		"db/migrations/embed.go":                                       "package migrations\n",
		"internal/schema/apply.go":                                     "package schema\n\n" + imports("db/schema", "db/migrations"),
		"internal/schema/apply_test.go":                                "package schema\n\nfunc TestMain(m *testing.M) {}\n" + fixtureTests,
		"internal/schema/fingerprinttest/fingerprint.go":               "package fingerprinttest\n\n" + imports("internal/schema"),
		"internal/schema/fingerprinttest/shards/shard00/shard_test.go": "package shard00\n\n" + imports("internal/schema/fingerprinttest"),
		"internal/schema/fingerprinttest/shards/shard01/shard_test.go": "package shard01\n\n" + imports("internal/schema/fingerprinttest"),
		"tools/migrationcheck/main.go":                                 "package main\n\n" + imports("db/migrations") + "\nfunc main() {}\n",
		"internal/dbquery/registry.go":                                 "package dbquery\n",
		"internal/testdb/testdb.go":                                    "package testdb\n\n" + imports("db/schema"),
	} {
		f.put(t, path, body)
	}
	f.git(t, "add", "-A")
	f.git(t, "commit", "-q", "-m", "schema packages")
	f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
	return f
}

// putSchemaChange writes what a migration pull request changes: the step, the new fragment and
// the digest sidecar.
func putSchemaChange(t *testing.T, f *fastFixture) {
	t.Helper()
	f.put(t, "db/migrations/137_example.sql", "select 137;\n")
	f.put(t, "db/schema/000000001125_example.sql", "select 1125;\n")
	f.put(t, "db/schema/schema.sha256", "0000\n")
}

var schemaSet = []string{
	"db/schema", "db/migrations", "internal/schema", "internal/schema/fingerprinttest",
	"internal/schema/fingerprinttest/shards/shard00", "internal/schema/fingerprinttest/shards/shard01",
	"tools/migrationcheck", "internal/dbquery",
}

// A db/schema or db/migrations change no longer runs the whole suite on a pull request: it adds the
// schema set to whatever else the change selects, and the whole suite waits for the nightly.
func TestGoFastScopeAddsTheSchemaSetForASchemaChange(t *testing.T) {
	t.Parallel()
	t.Run("a migration step, fragment and digest select exactly the schema set", func(t *testing.T) {
		f := newSchemaFixture(t)
		putSchemaChange(t, f)
		run := runScopeRecipe(t, f, "test-go-scope")
		run.wantTargeted(t, schemaSet...)
		for _, want := range []string{"schema set", "nightly"} {
			if !strings.Contains(run.output, want) {
				t.Errorf("output does not say %q\n%s", want, run.output)
			}
		}
	})
	t.Run("a snapshot and a regenerated embed.go select the schema set too", func(t *testing.T) {
		f := newSchemaFixture(t)
		f.put(t, "db/migrations/snapshots/136.sql.gz", "x\n")
		f.put(t, "db/schema/embed.go", "package schema\n\nconst N = 2\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, schemaSet...)
	})
	t.Run("a Go change beside it adds its package and direct importers", func(t *testing.T) {
		f := newSchemaFixture(t)
		putSchemaChange(t, f)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, append([]string{"internal/leaf", "internal/mid", "internal/xtest", "internal/testonly"}, schemaSet...)...)
	})
	t.Run("the CI base form selects the same set", func(t *testing.T) {
		f := newSchemaFixture(t)
		base := strings.TrimSpace(f.output(t, "rev-parse", "HEAD"))
		putSchemaChange(t, f)
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "migration")
		runScopeRecipe(t, f, "test-go-scope", "GO_FAST_BASE="+base).wantTargeted(t, schemaSet...)
	})
	for _, tc := range []struct{ name, path, body, why string }{
		{"beside sqlc.yaml it stays full", "sqlc.yaml", "version: 2\n", "sqlc.yaml"},
		{"beside go.work it stays full", "go.work", "go 1.21\n\nuse .\n", "go.work"},
		{"beside a file under the Go tree in no package it stays full", "internal/gone/x.txt", "x\n", "internal/gone/x.txt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newSchemaFixture(t)
			putSchemaChange(t, f)
			f.put(t, tc.path, tc.body)
			runScopeRecipe(t, f, "test-go-scope").wantFull(t, tc.why)
		})
	}
	t.Run("an unknown change set stays full", func(t *testing.T) {
		f := newSchemaFixture(t)
		putSchemaChange(t, f)
		runScopeRecipe(t, f, "test-go-scope", "GO_FAST_BASE=UNKNOWN").wantFull(t, "UNKNOWN")
	})
	t.Run("a schema set entry that names no package stays full", func(t *testing.T) {
		f := newSchemaFixture(t)
		f.put(t, "internal/gaterecipe/race-schema-set.txt", pkg("internal/gone")+"\n")
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "stale set")
		f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
		putSchemaChange(t, f)
		runScopeRecipe(t, f, "test-go-scope").wantFull(t, "race-schema-set")
	})
	t.Run("a gate runs the guards and the schema set, not the whole suite", func(t *testing.T) {
		f := newSchemaFixture(t)
		putSchemaChange(t, f)
		run := runScopeRecipe(t, f, "test-go-fast")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		joined := strings.Join(run.tests, "\n")
		if !strings.Contains(joined, "-run ^(TestGuardOne|TestGuardTwo)$") {
			t.Errorf("the guards did not run: %v", run.tests)
		}
		run.wantSchemaShardsIn(t, f.dir, "15m")
		tested := map[string]bool{}
		for _, call := range run.tests {
			if strings.Contains(call, "-run ^(TestGuardOne|TestGuardTwo)$") {
				continue
			}
			for _, field := range strings.Fields(call) {
				if strings.HasPrefix(field, modulePath+"/") {
					tested[strings.TrimPrefix(field, modulePath+"/")] = true
				}
			}
		}
		var got []string
		for p := range tested {
			got = append(got, p)
		}
		if !equalSets(got, schemaSet) {
			t.Errorf("a schema change tested %v, want exactly the schema set %v\n%s", got, schemaSet, run.output)
		}
	})
}

// The repository's schema set holds the packages the owner named (2026-11-26): the migration proofs
// and schema guards, the migration checker, every fingerprint shard package on disk, the schema
// package and the query registry. Each entry must name a package of the module.
func TestSchemaSetCoversTheMigrationProofs(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "internal/gaterecipe/race-schema-set.txt")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	list := exec.Command("go", "list", "./...") // #nosec G204 -- fixed program and arguments.
	list.Dir = repoRoot
	list.Env = recipeEnv()
	out, err := list.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	packages := strings.Fields(string(out))
	selected := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		entry := strings.TrimSpace(line)
		if entry == "" || strings.HasPrefix(entry, "#") {
			continue
		}
		base, tree := strings.CutSuffix(entry, "/...")
		matched := false
		for _, p := range packages {
			if p == base || (tree && strings.HasPrefix(p, base+"/")) {
				selected[strings.TrimPrefix(p, modulePath+"/")] = true
				matched = true
			}
		}
		if !matched {
			t.Errorf("race-schema-set.txt entry %s names no package of the module", entry)
		}
	}
	want := []string{"internal/schema", "internal/schema/fingerprinttest", "tools/migrationcheck", "db/schema", "internal/dbquery"}
	shards, err := os.ReadDir(filepath.Join(repoRoot, "internal/schema/fingerprinttest/shards"))
	if err != nil || len(shards) == 0 {
		t.Fatalf("fingerprint shard packages: %v %v", shards, err)
	}
	for _, shard := range shards {
		if shard.IsDir() {
			want = append(want, "internal/schema/fingerprinttest/shards/"+shard.Name())
		}
	}
	for _, p := range want {
		if !selected[p] {
			t.Errorf("the schema set does not hold %s", p)
		}
	}
}

func hasLine(output, want string) bool {
	for _, line := range strings.Split(output, "\n") {
		if line == want {
			return true
		}
	}
	return false
}

// A selection over go_fast_split_seconds runs one internal/schema process or declared whole
// package after another in a single job, so CI splits it across the race shards; under
// go_fast_wide_seconds a main push still runs it there, as its pull request did.
func TestGoFastScopeSplitsAMidSizedSelection(t *testing.T) {
	t.Parallel()
	weights := map[string]float64{}
	for k, v := range smallWeights {
		weights[k] = v
	}
	weights["internal/mid"] = 400
	f := newScopeFixture(t, weights)
	f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
	run := runScopeRecipe(t, f, "test-go-scope")
	run.wantMode(t, "split", "internal/leaf", "internal/mid", "internal/xtest", "internal/testonly")
	if !strings.Contains(run.output, "over 300 s for one job") {
		t.Errorf("output does not say why the selection is split\n%s", run.output)
	}
	if hasLine(run.output, "main-push deferred") {
		t.Errorf("a selection under go_fast_wide_seconds must still run on a main push\n%s", run.output)
	}
}

// The scope step turns the plan into the job's mode: a main push defers full and the splits the plan
// marks main-push deferred, and runs a narrower split in the shards; a pull request never defers.
func TestCIScopeStepDefersOnlyWideSelectionsOnMain(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	var script string
	for _, step := range ci.Jobs["go-test-scope"].Steps {
		if step.Name == "Decide the Go test scope" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("go-test-scope has no scope step")
	}
	for _, tc := range []struct {
		name, event, plan, want string
	}{
		{"push, targeted", "push", "mode targeted", "targeted"},
		{"push, split", "push", "mode split\nreason over 300 s", "split"},
		{"push, wide split", "push", "mode split\nmain-push deferred", "deferred"},
		{"push, full", "push", "mode full", "deferred"},
		{"push, no plan", "push", "", "deferred"},
		{"pull request, wide split", "pull_request", "mode split\nmain-push deferred", "split"},
		{"pull request, full", "pull_request", "mode full", "full"},
		{"pull request, known paths", "pull_request", "mode targeted", "targeted"},
		{"pull request, unknown paths", "pull_request", "mode targeted", "split"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, filepath.Join(dir, "just"), "#!/usr/bin/env bash\nprintf '%s\\n' \"$STUB_PLAN\"\n")
			if err := os.Chmod(filepath.Join(dir, "just"), 0o700); err != nil { // #nosec G302 -- an executable stub in a test temp dir.
				t.Fatal(err)
			}
			output, githubEnv := filepath.Join(dir, "output"), filepath.Join(dir, "env")
			cmd := exec.Command("bash", "-c", script) // #nosec G204 -- the repository's own workflow step.
			cmd.Dir = repoRoot
			cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "EVENT="+tc.event,
				"BEFORE=1111111111111111111111111111111111111111", "STUB_PLAN="+tc.plan, "GITHUB_OUTPUT="+output, "GITHUB_ENV="+githubEnv)
			cmd.Env = append(cmd.Env, "KNOWN_PATHS="+strconv.FormatBool(tc.name != "pull request, unknown paths"))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("scope step: %v\n%s", err, out)
			}
			raw, err := os.ReadFile(output) // #nosec G304 -- test temp file.
			if err != nil {
				t.Fatal(err)
			}
			if !hasLine(string(raw), "mode="+tc.want) {
				t.Errorf("outputs %q, want mode=%s", raw, tc.want)
			}
		})
	}
}

// wideWeights makes a change to internal/leaf select more than go_fast_wide_seconds.
func wideWeights() map[string]float64 {
	weights := map[string]float64{}
	for k, v := range smallWeights {
		weights[k] = v
	}
	weights["internal/mid"] = 1801
	return weights
}

func TestGoFastScopeSplitsAWideSelection(t *testing.T) {
	t.Parallel()
	t.Run("the scope keeps the selection and says split", func(t *testing.T) {
		f := newScopeFixture(t, wideWeights())
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		run := runScopeRecipe(t, f, "test-go-scope")
		run.wantMode(t, "split", "internal/leaf", "internal/mid", "internal/xtest", "internal/testonly")
		if !strings.Contains(run.output, "over 1800") {
			t.Errorf("output does not say why the selection is split\n%s", run.output)
		}
		if !hasLine(run.output, "main-push deferred") {
			t.Errorf("a selection over go_fast_wide_seconds must tell a main push to defer it\n%s", run.output)
		}
	})
	t.Run("a gate runs the guards and the selection in one job, not the whole suite", func(t *testing.T) {
		f := newScopeFixture(t, wideWeights())
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		run := runScopeRecipe(t, f, "test-go-fast")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		joined := strings.Join(run.tests, "\n")
		if !strings.Contains(joined, "-run ^(TestGuardOne|TestGuardTwo)$") {
			t.Errorf("the guards did not run: %v", run.tests)
		}
		for _, want := range []string{pkg("internal/leaf"), pkg("internal/mid"), pkg("internal/xtest"), pkg("internal/testonly")} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s was not tested: %v", want, run.tests)
			}
		}
		if strings.Contains(joined, pkg("internal/top")) || strings.Contains(joined, pkg("internal/unrelated")+" ") {
			t.Errorf("a split selection ran packages it did not select: %v", run.tests)
		}
	})
	t.Run("the shards together run exactly the selection, each package once", func(t *testing.T) {
		f := newScopeFixture(t, wideWeights())
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		seen := map[string]int{}
		for _, shard := range []string{"1 2", "2 2"} {
			run := runScopeRecipe(t, f, "test-go-scope-shard "+shard)
			if run.err != nil {
				t.Fatalf("shard %s failed: %v\n%s", shard, run.err, run.output)
			}
			for _, call := range run.tests {
				for _, field := range strings.Fields(call) {
					if strings.HasPrefix(field, modulePath+"/") {
						seen[strings.TrimPrefix(field, modulePath+"/")]++
					}
				}
			}
		}
		want := map[string]int{"internal/leaf": 1, "internal/mid": 1, "internal/xtest": 1, "internal/testonly": 1}
		if !reflect.DeepEqual(seen, want) {
			t.Errorf("the shards ran %v, want %v", seen, want)
		}
	})
	t.Run("a shard of a full scope is a shard of the whole suite", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		var joined string
		for _, shard := range []string{"1 2", "2 2"} {
			run := runScopeRecipe(t, f, "test-go-scope-shard "+shard, "GO_FAST_BASE=")
			if run.err != nil {
				t.Fatalf("shard %s failed: %v\n%s", shard, run.err, run.output)
			}
			joined += strings.Join(run.tests, "\n") + "\n"
		}
		for _, want := range []string{pkg("internal/top"), pkg("internal/unrelated"), pkg("internal/httpapi")} {
			if !strings.Contains(joined, want) {
				t.Errorf("the whole suite's shards did not run %s: %s", want, joined)
			}
		}
	})
}

// depMod is the fixture's go.mod with two local module dependencies at the given versions.
func depMod(dep, other string) string {
	return "module " + modulePath + "\n\ngo 1.21\n\nrequire (\n\texample.invalid/dep " + dep + "\n\texample.invalid/other " + other +
		" // indirect\n)\n\nreplace (\n\texample.invalid/dep => ./third_party/dep\n\texample.invalid/other => ./third_party/other\n)\n"
}

// newDepFixture adds two local modules: internal/usesdep imports example.invalid/dep, internal/viadep's
// test reaches it only through usesdep, and internal/usesother's test imports example.invalid/other.
func newDepFixture(t *testing.T) *fastFixture {
	t.Helper()
	f := newScopeFixture(t, smallWeights)
	f.put(t, "third_party/dep/go.mod", "module example.invalid/dep\n\ngo 1.21\n")
	f.put(t, "third_party/dep/dep.go", "package dep\n\nconst D = 1\n")
	f.put(t, "third_party/other/go.mod", "module example.invalid/other\n\ngo 1.21\n")
	f.put(t, "third_party/other/other.go", "package other\n\nconst O = 1\n")
	f.put(t, "go.mod", depMod("v1.0.0", "v1.0.0"))
	f.put(t, "internal/usesdep/usesdep.go", "package usesdep\n\nimport \"example.invalid/dep\"\n\nvar U = dep.D\n")
	f.put(t, "internal/usesdep/usesdep_test.go", "package usesdep\n\nimport \"testing\"\n\nfunc TestU(t *testing.T) { _ = U }\n")
	f.put(t, "internal/viadep/viadep.go", "package viadep\n")
	f.put(t, "internal/viadep/viadep_test.go", "package viadep\n\nimport (\n\t\"testing\"\n\n\t\""+modulePath+"/internal/usesdep\"\n)\n\nfunc TestV(t *testing.T) { _ = usesdep.U }\n")
	f.put(t, "internal/usesother/usesother.go", "package usesother\n")
	f.put(t, "internal/usesother/usesother_test.go", "package usesother\n\nimport (\n\t\"testing\"\n\n\t\"example.invalid/other\"\n)\n\nfunc TestO(t *testing.T) { _ = other.O }\n")
	f.git(t, "add", "-A")
	f.git(t, "commit", "-q", "-m", "fixture dependencies")
	f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
	return f
}

// A dependency change selects the packages whose tests reach the changed module, however
// indirectly, beside the repository readers (go.mod is outside the Go tree), and nothing else.
func TestGoFastScopeSelectsWhatAChangedModuleReaches(t *testing.T) {
	t.Parallel()
	t.Run("a require bump", func(t *testing.T) {
		f := newDepFixture(t)
		f.put(t, "go.mod", depMod("v1.1.0", "v1.0.0"))
		run := runScopeRecipe(t, f, "test-go-scope")
		run.wantTargeted(t, "internal/usesdep", "internal/viadep", "internal/p2", "internal/p3")
		if !strings.Contains(run.output, "example.invalid/dep") {
			t.Errorf("output does not name the changed module\n%s", run.output)
		}
	})
	t.Run("an indirect require bump", func(t *testing.T) {
		f := newDepFixture(t)
		f.put(t, "go.mod", depMod("v1.0.0", "v1.0.1"))
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/usesother", "internal/p2", "internal/p3")
	})
	t.Run("a go.sum change alone", func(t *testing.T) {
		f := newDepFixture(t)
		f.put(t, "go.sum", "example.invalid/other v1.0.0 h1:AAAA=\nexample.invalid/other v1.0.0/go.mod h1:BBBB=\n")
		runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, "internal/usesother", "internal/p2", "internal/p3")
	})
	t.Run("a committed bump against an explicit base", func(t *testing.T) {
		f := newDepFixture(t)
		base := strings.TrimSpace(f.output(t, "rev-parse", "HEAD"))
		f.put(t, "go.mod", depMod("v1.1.0", "v1.0.0"))
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "bump")
		runScopeRecipe(t, f, "test-go-scope", "GO_FAST_BASE="+base).wantTargeted(t, "internal/usesdep", "internal/viadep", "internal/p2", "internal/p3")
	})
	t.Run("a go version change is still full", func(t *testing.T) {
		f := newDepFixture(t)
		f.put(t, "go.mod", strings.Replace(depMod("v1.1.0", "v1.0.0"), "go 1.21", "go 1.22", 1))
		runScopeRecipe(t, f, "test-go-scope").wantFull(t, "go.mod changes a directive")
	})
}

func (f *fastFixture) output(t *testing.T, args ...string) string {
	t.Helper()
	out, err := f.gitCmd(args...).Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return string(out)
}

func TestGoGuardInstrumentation(t *testing.T) {
	t.Parallel()
	f := newScopeFixture(t, smallWeights)
	const list = "internal/gaterecipe/go-guard-tests.txt"
	// A single package can contain both scanners and concurrent product tests.
	f.put(t, list, "internal/p1 TestScanner source\ninternal/p1 TestServer race\n")
	run := runScopeRecipe(t, f, "test-go-guards")
	if run.err != nil || len(run.tests) != 2 {
		t.Fatalf("want separate source and race runs, got %v: %v\n%s", run.tests, run.err, run.output)
	}
	for name, race := range map[string]bool{"TestScanner": false, "TestServer": true} {
		if !slices.ContainsFunc(run.tests, func(call string) bool {
			return strings.Contains(call, "-run ^("+name+")$ ./internal/p1") &&
				slices.Contains(strings.Fields(call), "-race") == race && strings.Contains(call, "-count=1")
		}) {
			t.Errorf("want %s with race=%t, got %v", name, race, run.tests)
		}
		missing := runScopeRecipe(t, f, "test-go-guards", "STUB_GUARD_MISSING="+name)
		if missing.err == nil || !strings.Contains(missing.output, name+" did not pass") {
			t.Errorf("missing %s must fail: %v\n%s", name, missing.err, missing.output)
		}
	}
	f.put(t, list, "internal/p1 TestServer unknown\n")
	if invalid := runScopeRecipe(t, f, "test-go-guards"); invalid.err == nil || len(invalid.tests) != 0 {
		t.Errorf("unknown guard mode was not rejected before testing: %v\n%s", invalid.err, invalid.output)
	}
}

func TestGoFastAlwaysRunsTheGuards(t *testing.T) {
	t.Parallel()
	guardCalls := func(r scopeRun) []string {
		var calls []string
		for _, call := range r.tests {
			if strings.Contains(call, "-run ^(TestGuardOne|TestGuardTwo)$") {
				calls = append(calls, call)
			}
		}
		return calls
	}
	t.Run("with no change", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		run := runScopeRecipe(t, f, "test-go-fast")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		calls := guardCalls(run)
		if len(run.tests) != 1 || len(calls) != 1 {
			t.Fatalf("go test calls = %v, want only the guard run", run.tests)
		}
		for _, want := range []string{"-race", "-count=1", "-v", "./internal/unrelated", "./internal/p1"} {
			if !strings.Contains(calls[0], want) {
				t.Errorf("guard run %q lacks %s", calls[0], want)
			}
		}
	})
	t.Run("beside the selected packages", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		run := runScopeRecipe(t, f, "test-go-fast")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		if len(guardCalls(run)) != 1 {
			t.Fatalf("no guard run in %v", run.tests)
		}
		joined := strings.Join(run.tests, "\n")
		for _, want := range []string{pkg("internal/leaf"), pkg("internal/mid"), pkg("internal/xtest"), pkg("internal/testonly")} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s was not tested: %v", want, run.tests)
			}
		}
		if strings.Contains(joined, pkg("internal/top")) {
			t.Errorf("internal/top is two imports away and was tested: %v", run.tests)
		}
		if run.leaked != "" {
			t.Errorf("go test inherited GATE_GO_PACKAGES_FILE, so a recipe test would run a narrowed suite: %s", run.leaked)
		}
	})
	t.Run("a guard that did not pass by name fails the run", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		run := runScopeRecipe(t, f, "test-go-fast", "STUB_GUARD_MISSING=TestGuardTwo")
		if run.err == nil || !strings.Contains(run.output, "TestGuardTwo") {
			t.Errorf("a guard that never ran must fail the set: err %v\n%s", run.err, run.output)
		}
	})
	t.Run("a failing guard fails the run", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		if run := runScopeRecipe(t, f, "test-go-fast", "STUB_FAIL=1"); run.err == nil {
			t.Errorf("a failing guard run passed\n%s", run.output)
		}
	})
	t.Run("an uncomputable scope runs the whole suite", func(t *testing.T) {
		f := newScopeFixture(t, smallWeights)
		f.git(t, "update-ref", "-d", "refs/remotes/origin/main")
		run := runScopeRecipe(t, f, "test-go-fast")
		if run.err != nil {
			t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
		}
		joined := strings.Join(run.tests, "\n")
		for _, want := range []string{pkg("internal/top"), pkg("internal/unrelated"), pkg("internal/httpapi")} {
			if !strings.Contains(joined, want) {
				t.Errorf("the whole suite did not run %s: %v", want, run.tests)
			}
		}
		if len(guardCalls(run)) != 0 {
			t.Errorf("the whole suite already holds the guards: %v", run.tests)
		}
	})
}

// requiredGuards are the tests the owner's decision names; go-guard-tests.txt may hold more.
var requiredGuards = map[string][]string{
	"internal/authz": {"TestRoleNameAuthorityIsAllowlisted", "TestCapabilitiesBuiltFromStringsAreClosed", "TestDirectRoleCapabilityAuthorityUsesPrincipal"},
	"internal/mdm/profiles/nativeownercallsites": {"TestNativeOwnerCallSiteAllowlist", "TestOIDCSessionAuthorityIsSelectedOnlyAtServingBoundaries"},
	"internal/httpapi":                           {"TestEveryMountedRouteDeclaresItsAuthority", "TestRouteRegistrationsAreWalked", "TestAgentCredentialRouteInventory", "TestADEOnboardingProductionRoutes", "TestADEOnboardingRequiresService", "TestADEOnboardingRealHTTPServiceClientLifecycle"},
	"cmd/brewmdmd":                               {"TestDevelopmentAuthenticationRuntimeIsAbsentByDefault", "TestDevelopmentAuthenticationRuntimeRefusesProductionIndicatorsBeforePublishing"},
	"tools/migrationcheck":                       {"TestGateBatchedMergeCustody", "TestGateRejectsWorktreeIndexDrift", "TestGateRejectsUnmatchedStepDigest", "TestGateRejectsTamperedPriorStep", "TestGateRejectsTamperedPriorSnapshot", "TestGateRejectsUntrackedAndIgnoredSQLInputs"},
	"internal/schema":                            {"TestWithMigrationsRejectsNonCanonicalChains", "TestApplyRejectsUnknownTamperedMissingAndExtraLedgerPrefixes", "TestApplyRejectsTamperedMigrationSourceAsSchemaMismatch", "TestCurrentSchemaNumericAndSQLCByteOrdersAgree", "TestFreshSchemaByteOrderCatalogMatchesRuntime"},
}

// Every guard names a real test function of its package, so a rename cannot leave the fast set
// asserting nothing, and the guards the owner named stay on the list.
func TestGoGuardListNamesRealTests(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "internal/gaterecipe/go-guard-tests.txt")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || (fields[2] != "source" && fields[2] != "race") {
			t.Fatalf("guard line %q is not <package dir> <test name> <source|race>", line)
		}
		if listed[fields[0]] == nil {
			listed[fields[0]] = map[string]bool{}
		}
		if listed[fields[0]][fields[1]] {
			t.Errorf("guard %s %s is listed twice", fields[0], fields[1])
		}
		listed[fields[0]][fields[1]] = true
	}
	for dir, names := range listed {
		have := testFuncs(t, filepath.Join(repoRoot, filepath.FromSlash(dir)))
		for name := range names {
			if !have[name] {
				t.Errorf("guard %s %s names no test function there", dir, name)
			}
		}
	}
	for dir, names := range requiredGuards {
		for _, name := range names {
			if !listed[dir][name] {
				t.Errorf("required guard %s %s is not on the list", dir, name)
			}
		}
	}
}

// The tests that read documentation run only through this list and
// internal/config, so each line must name a real test, and just test-docs fails
// one that does not pass by name.
func TestDocsTestListNamesRealTests(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "internal/gaterecipe/docs-tests.txt")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	listed := 0
	for line := range strings.Lines(string(raw)) {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 2 {
			t.Fatalf("docs test line %q is not <package dir> <test name>", line)
		}
		listed++
		if !testFuncs(t, filepath.Join(repoRoot, filepath.FromSlash(fields[0])))[fields[1]] {
			t.Errorf("docs test %s %s names no test function there", fields[0], fields[1])
		}
	}
	if listed == 0 {
		t.Error("docs-tests.txt lists no test")
	}
}

func testFuncs(t *testing.T, dir string) map[string]bool {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no test files in %s: %v", dir, err)
	}
	found := map[string]bool{}
	for _, path := range files {
		source, err := os.ReadFile(path) // #nosec G304 -- repository test files selected by the guard lists.
		if err != nil {
			t.Fatal(err)
		}
		_, file, err := repotest.ParseFile(path, source, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
				found[fn.Name.Name] = true
			}
		}
	}
	return found
}

// The workflow runs the fast set on every pull request and main push, the shards only when the
// scope says full (or could not say), and ci-success requires whichever ran.
func TestCIRunsTheFastSetAndRequiresIt(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	scope, ok := ci.Jobs["go-test-scope"]
	if !ok {
		t.Fatal("ci.yml has no go-test-scope job")
	}
	if strings.Contains(scope.If, "pull_request") {
		t.Errorf("go-test-scope if = %q, want it on pull requests too", scope.If)
	}
	fast, ok := ci.Jobs["go-test-fast"]
	if !ok {
		t.Fatal("ci.yml has no go-test-fast job")
	}
	if strings.Contains(fast.If, "pull_request") {
		t.Errorf("go-test-fast if = %q, want it on pull requests too", fast.If)
	}
	var ranFast, scoped bool
	for _, step := range scope.Steps {
		scoped = scoped || strings.Contains(step.Run, "just test-go-scope")
	}
	for _, step := range fast.Steps {
		ranFast = ranFast || strings.Contains(step.Run, "just test-go-scope-shard 1 1")
	}
	if !ranFast || !scoped {
		t.Errorf("go-test-scope must decide with just test-go-scope and go-test-fast must run the one-shard selection: scope %v, run %v", scoped, ranFast)
	}
	smoke, ok := ci.Jobs["console-smoke"]
	if !ok || !usesConsoleAction(smoke) {
		t.Fatalf("ci.yml must run the browser smoke through %s", consoleAction)
	}
	if strings.Contains(smoke.If, "pull_request") {
		t.Errorf("console-smoke if = %q, want it on pull requests too", smoke.If)
	}
	if _, ok := ci.Jobs["console-e2e"]; ok {
		t.Error("ci.yml still runs the full browser suite: only the smoke should run")
	}
	shards := ci.Jobs["go-test-race"]
	if shards.Needs != "go-test-scope" || !strings.Contains(shards.If, "!cancelled()") || !strings.Contains(shards.If, "needs.go-test-scope.outputs.mode != 'targeted' && needs.go-test-scope.outputs.mode != 'deferred'") {
		t.Errorf("go-test-race must need go-test-scope and run unless the scope is targeted or deferred: needs %v, if %q", shards.Needs, shards.If)
	}
	var scopedShards bool
	for _, step := range shards.Steps {
		scopedShards = scopedShards || (strings.Contains(step.Run, "just test-go-scope-shard") && strings.Contains(step.Env["GO_FAST_BASE"], "needs.go-test-scope.outputs.base"))
	}
	if !scopedShards {
		t.Error("go-test-race must run just test-go-scope-shard from go-test-scope's base, so a split selection is what the shards run")
	}
	guards := ci.Jobs["go-test-guards"]
	if !strings.Contains(guards.If, `["targeted", "split", "deferred"]`) {
		t.Errorf("guard matrix must run in targeted, split and deferred modes: %s", guards.If)
	}
	needs, _ := ci.Jobs["ci-success"].Needs.([]any)
	for id := range ci.Jobs {
		if id != "ci-success" && !slices.Contains(needs, any(id)) {
			t.Errorf("ci-success does not require %s", id)
		}
	}
	if ci.Jobs["ci-success"].Name != "ci-success" {
		t.Errorf("the required check is named %q", ci.Jobs["ci-success"].Name)
	}
}

func TestCIGuardShardsCoverTheWholeList(t *testing.T) {
	t.Parallel()
	const list = "internal/gaterecipe/go-guard-tests.txt"
	const workflow = ".github/workflows/ci.yml"
	var ci workflowFile
	readYAML(t, workflow, &ci)
	job := ci.Jobs["go-test-guards"]
	matrix := job.Strategy.Matrix["shard"]
	var shards []string
	if err := matrix.Decode(&shards); err != nil || len(shards) < 2 || job.Strategy.FailFast == nil || *job.Strategy.FailFast {
		t.Fatalf("guard matrix must report every shard: %v, %v", shards, err)
	}
	step := ciStep(t, workflow, "go-test-guards", "Run the guard tests")
	if step.Run != `just test-go-guards `+list+` "$SHARD" </dev/null` || step.Env["SHARD"] != "${{ matrix.shard }}" {
		t.Fatalf("guard matrix does not pass the registered tests and the shard: %+v", step)
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, list)) // #nosec G304 -- fixed repository file.
	if err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, line := range strings.Split(string(data), "\n") {
		if line != "" && !strings.HasPrefix(line, "#") {
			want = append(want, line)
		}
	}
	// A package introduced after this matrix was written must have a home as well.
	want = append(want, "internal/future TestNewGuard race", "internal/future TestNewScanner source")
	fixture := filepath.Join(t.TempDir(), "guards.txt")
	write(t, fixture, strings.Join(want, "\n")+"\n")
	var got []string
	for _, shard := range shards {
		cmd := exec.CommandContext(t.Context(), "just", "test-go-guards", fixture, shard, "--list") // #nosec G204 -- checked-in recipe, synthetic input.
		cmd.Dir = repoRoot
		cmd.Env = recipeEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("list guard shard %s: %v\n%s", shard, err, out)
		}
		got = append(got, strings.Split(strings.TrimSpace(string(out)), "\n")...)
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Errorf("the CI matrix lists %d guards, want all %d guards exactly once", len(got), len(want))
	}
}

// ci-success's own script decides, so run it: a skipped shard job passes only beside a targeted
// fast run, and anything else that did not succeed fails.
func TestCISuccessAcceptsSkippedShardsOnlyForATargetedRun(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	var script string
	for _, step := range ci.Jobs["ci-success"].Steps {
		if step.Name == "Fail if a required check did not run" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("ci-success has no required-check step")
	}
	for _, tc := range []struct {
		name, mode, scope, fast, race, python, spec string
		pass                                        bool
	}{
		{"targeted, shards skipped", "targeted", "success", "success", "skipped", "success", "success", true},
		{"deferred on a pull request", "deferred", "success", "success", "skipped", "success", "success", false},
		{"deferred on main, shards skipped", "deferred", "success", "success", "skipped", "success", "success", true},
		{"split, shards passed", "split", "success", "success", "success", "success", "success", true},
		{"split, shards skipped", "split", "success", "success", "skipped", "success", "success", false},
		{"deferred, fast failed", "deferred", "success", "failure", "skipped", "success", "success", false},
		{"full, shards passed", "full", "success", "success", "success", "success", "success", true},
		{"full, shards skipped", "full", "success", "success", "skipped", "success", "success", false},
		{"full, shards failed", "full", "success", "success", "failure", "success", "success", false},
		{"no mode, shards skipped", "", "success", "success", "skipped", "success", "success", false},
		{"scope skipped", "targeted", "skipped", "success", "skipped", "success", "success", false},
		{"scope failed", "", "failure", "skipped", "success", "success", "success", false},
		{"targeted, fast skipped", "targeted", "success", "skipped", "skipped", "success", "success", false},
		{"targeted, Python skipped", "targeted", "success", "success", "skipped", "skipped", "success", false},
		{"targeted, Python failed", "targeted", "success", "success", "skipped", "failure", "success", false},
		{"targeted, spec skipped", "targeted", "success", "success", "skipped", "success", "skipped", false},
		{"targeted, spec failed", "targeted", "success", "success", "skipped", "success", "failure", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("bash", "-euo", "pipefail", "-c", script) // #nosec G204 -- the repository's own workflow step.
			cmd.Env = append(os.Environ(), "CHANGES=success", "DOCS_ONLY=false", "RUN_DOCS=false", "DOC_TESTS=skipped", "RUN_WEB=true", "RUN_PYTHON=true", "WEB_UNIT=success", "GO_CHECKS=success", "GO_BUILD=success", "GO_LINT=success", "WEB_CHECKS=success", "CONSOLE_SMOKE=success",
				"GO_SCOPE="+tc.scope, "GO_FAST="+tc.fast, "GO_RACE="+tc.race, "GO_MODE="+tc.mode, "PYTHON_CHECKS="+tc.python, "SPEC_CHECKS="+tc.spec,
				"REHEARSAL_REQUIRED=false", "REHEARSAL=skipped")
			guards := "success"
			if tc.mode == "full" {
				guards = "skipped"
			}
			cmd.Env = append(cmd.Env, "GO_GUARDS="+guards)
			if tc.name == "deferred on main, shards skipped" || tc.name == "deferred, fast failed" {
				cmd.Env = append(cmd.Env, "GITHUB_EVENT_NAME=push", "PUBLISH=true", "CONTAINER=skipped", "CONTAINER_PUBLISH=success")
			} else {
				cmd.Env = append(cmd.Env, "GITHUB_EVENT_NAME=pull_request", "PUBLISH=false", "CONTAINER=success", "CONTAINER_PUBLISH=skipped")
			}
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass {
				t.Errorf("exit %v, want pass=%v\n%s", err, tc.pass, out)
			}
		})
	}
}

func TestCISuccessRequiresSelectedImageRehearsal(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	script := prMergeStep(t, ci, "ci-success", "Fail if a required check did not run")
	for _, tc := range []struct {
		name, required, result string
		pass                   bool
	}{
		{"unselected", "false", "skipped", true},
		{"selected and passed", "true", "success", true},
		{"selected but skipped", "true", "skipped", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", script) // #nosec G204 -- the repository's own workflow step.
			cmd.Env = append(os.Environ(), "CHANGES=success", "DOCS_ONLY=false", "RUN_DOCS=false", "DOC_TESTS=skipped", "RUN_WEB=true", "RUN_PYTHON=true", "WEB_UNIT=success", "GO_CHECKS=success", "GO_BUILD=success", "GO_LINT=success", "WEB_CHECKS=success",
				"CONSOLE_SMOKE=success", "CONTAINER=success", "CONTAINER_PUBLISH=skipped", "PUBLISH=false", "GO_SCOPE=success", "GO_FAST=success", "GO_GUARDS=success", "GO_RACE=skipped",
				"GO_MODE=targeted", "PYTHON_CHECKS=success", "SPEC_CHECKS=success", "REHEARSAL_REQUIRED="+tc.required, "REHEARSAL="+tc.result)
			out, err := cmd.CombinedOutput()
			if (err == nil) != tc.pass || (!tc.pass && !strings.Contains(string(out), "required private image rehearsal")) {
				t.Fatalf("exit %v, want pass=%v\n%s", err, tc.pass, out)
			}
		})
	}
}

func TestNightlyRunsTheFullSuites(t *testing.T) {
	t.Parallel()
	var nightly struct {
		On          map[string]any
		Permissions map[string]string
		Jobs        map[string]struct {
			If             string
			Needs          []string
			TimeoutMinutes int `yaml:"timeout-minutes"`
			Strategy       struct {
				FailFast *bool `yaml:"fail-fast"`
				Matrix   struct{ Shard []int }
			}
			Steps []struct {
				workflowStep    `yaml:",inline"`
				TimeoutMinutes  int `yaml:"timeout-minutes"`
				ContinueOnError any `yaml:"continue-on-error"`
			}
		}
	}
	readYAML(t, ".github/workflows/nightly-full.yml", &nightly)
	if _, err := os.Stat(filepath.Join(repoRoot, ".github/workflows/console-e2e-nightly.yml")); err == nil {
		t.Error("console-e2e-nightly.yml still exists: the compiled proof belongs in go-repo-readers")
	}
	for _, trigger := range []string{"schedule", "workflow_dispatch"} {
		if _, ok := nightly.On[trigger]; !ok {
			t.Errorf("nightly lacks the %s trigger", trigger)
		}
	}
	if len(nightly.On) != 2 {
		t.Errorf("nightly triggers = %v, want only schedule and workflow_dispatch", nightly.On)
	}
	if len(nightly.Permissions) != 0 {
		t.Errorf("nightly workflow-level permissions = %v, want none: each job names its own", nightly.Permissions)
	}
	testJobs := []string{"go-race", "go-repo-readers", "go-httpapi", "go-schema"}
	for id := range nightly.Jobs {
		if id != "report-failure" && !slices.Contains(testJobs, id) {
			t.Errorf("unexpected nightly job %q: the nightly runs only Go race, repository readers, httpapi, schema and the failure report", id)
		}
	}
	race := nightly.Jobs["go-race"]
	if got := race.Strategy.Matrix.Shard; !reflect.DeepEqual(got, ciRaceShardIndices(t)) {
		t.Errorf("nightly go-race shards = %v, want the same shards as ci.yml", got)
	}
	if race.TimeoutMinutes != 150 {
		t.Errorf("nightly go-race timeout = %d, want the existing 150", race.TimeoutMinutes)
	}
	var shardRun bool
	for _, step := range race.Steps {
		shardRun = shardRun || strings.Contains(step.Run, "just test-go-shard")
	}
	if !shardRun {
		t.Error("the nightly must run the Go race shards")
	}
	readers := nightly.Jobs["go-repo-readers"]
	if readers.If != "" || readers.TimeoutMinutes != 45 {
		t.Errorf("repository readers must keep running on both triggers with a 45-minute timeout")
	}
	readerStep, adeStep, proofStep, cleanupStep := -1, -1, -1, -1
	const proofName = "Prove the compiled console sign-in and confirmation journey"
	const session = "${{ steps.go-test-env.outputs.testcontainers-session-id }}"
	for i, step := range readers.Steps {
		switch {
		case strings.Contains(step.Run, "just test-go-repo-readers ordinary"):
			readerStep = i
			if step.Env["GATE_TEST_P"] != "2" {
				t.Errorf("ordinary repository readers must cap package concurrency at 2, got %q", step.Env["GATE_TEST_P"])
			}
		case strings.Contains(step.Run, "just test-go-ade-fixtures"):
			adeStep = i
		case step.Name == proofName:
			if proofStep != -1 {
				t.Errorf("repository readers runs %q more than once", proofName)
			}
			proofStep = i
			if step.If != "" || (step.ContinueOnError != nil && step.ContinueOnError != false) {
				t.Errorf("%q must run on job success and propagate failure", proofName)
			}
			if step.TimeoutMinutes <= 0 || step.TimeoutMinutes > 10 || step.Env["TESTCONTAINERS_SESSION_ID"] != session {
				t.Errorf("%q must be bounded to at most 10 minutes and use the existing test session", proofName)
			}
			for _, line := range []string{
				`set -euo pipefail`,
				`GOFLAGS=-tags=http2legacy,console_bundle,oidc_binary_proof CGO_ENABLED=1 go test -race -timeout=8m -count=1 -v -run '^TestServingBinaryOIDCJourney$' ./cmd/brewmdmd </dev/null 2>&1 | tee "$log"`,
				`just --no-deps _require-pass "$log" TestServingBinaryOIDCJourney </dev/null`,
				`grep -Fq 'compiled console: sign-in, refusal, same-session confirmation and persisted admission verified' "$log"`,
			} {
				if !slices.Contains(strings.Split(step.Run, "\n"), line) {
					t.Errorf("%q lacks %q", proofName, line)
				}
			}
		case step.Uses == "./.github/actions/go-test-cleanup":
			cleanupStep = i
		}
	}
	if readerStep < 0 || adeStep <= readerStep || proofStep <= adeStep || cleanupStep <= proofStep {
		t.Errorf("go-repo-readers must run the ordinary repository readers, ADE fixtures and %q in order before cleanup", proofName)
	}
	httpapi := nightly.Jobs["go-httpapi"]
	if httpapi.If != "" || httpapi.TimeoutMinutes != 45 {
		t.Errorf("go-httpapi must keep running on both triggers with a 45-minute timeout")
	}
	httpapiStep, httpapiCleanup := -1, -1
	for i, step := range httpapi.Steps {
		switch {
		case strings.Contains(step.Run, "just test-go-repo-readers httpapi"):
			httpapiStep = i
			if step.Env["GATE_TEST_P"] != "1" || step.Env["TESTCONTAINERS_SESSION_ID"] != session {
				t.Errorf("go-httpapi must isolate httpapi with GATE_TEST_P=1 and use the existing test session")
			}
		case step.Uses == "./.github/actions/go-test-cleanup":
			httpapiCleanup = i
		}
	}
	if httpapiStep < 0 || httpapiCleanup <= httpapiStep {
		t.Error("go-httpapi must run just test-go-repo-readers httpapi before cleanup")
	}
	schema := nightly.Jobs["go-schema"]
	if schema.If != "" || schema.TimeoutMinutes != 45 {
		t.Errorf("go-schema must keep running on both triggers with a 45-minute timeout")
	}
	if schema.Strategy.FailFast == nil || *schema.Strategy.FailFast {
		t.Error("go-schema matrix must set fail-fast: false so every shard reports")
	}
	if got := schema.Strategy.Matrix.Shard; !reflect.DeepEqual(got, []int{1, 2, 3, 4}) {
		t.Errorf("go-schema shards = %v, want [1 2 3 4]", got)
	}
	schemaStep, schemaCleanup := -1, -1
	for i, step := range schema.Steps {
		switch {
		case strings.Contains(step.Run, `just test-go-repo-readers schema "$SHARD_INDEX/$SHARD_COUNT"`):
			schemaStep = i
			if step.Env["GATE_SCHEMA_P"] != "1" || step.Env["SHARD_INDEX"] != "${{ matrix.shard }}" || step.Env["SHARD_COUNT"] != "${{ strategy.job-total }}" || step.Env["TESTCONTAINERS_SESSION_ID"] != session {
				t.Errorf("go-schema must run with GATE_SCHEMA_P=1, matrix shard env and the existing test session")
			}
		case step.Uses == "./.github/actions/go-test-cleanup":
			schemaCleanup = i
		}
	}
	if schemaStep < 0 || schemaCleanup <= schemaStep {
		t.Error("go-schema must run just test-go-repo-readers schema before cleanup")
	}
	report := nightly.Jobs["report-failure"]
	if len(report.Needs) != len(testJobs) {
		t.Errorf("report-failure needs %v, want only %v", report.Needs, testJobs)
	}
	if !strings.Contains(report.If, "always()") || !strings.Contains(report.If, "github.ref == 'refs/heads/main'") {
		t.Errorf("report-failure if = %q, want it to evaluate failures on main only", report.If)
	}
	for _, want := range testJobs {
		if !slices.Contains(report.Needs, want) {
			t.Errorf("report-failure needs %v, want %s", report.Needs, want)
		}
		for _, result := range []string{"failure", "cancelled"} {
			if !strings.Contains(report.If, "needs."+want+".result == '"+result+"'") {
				t.Errorf("report-failure if = %q, want it to fire on %s %s", report.If, want, result)
			}
		}
	}
	for _, step := range report.Steps {
		if strings.Contains(step.Run, "gh issue comment") || strings.Contains(step.Run, "/comments") {
			t.Errorf("report-failure step %q adds a comment; the issue body is rewritten instead", step.Name)
		}
	}
}

// stubGh answers the issue list from STUB_ISSUES and records every call.
const stubGh = `#!/usr/bin/env bash
echo "$*" >> "$STUB_LOG"
case "$*" in
  *--paginate*) printf '%b' "${STUB_ISSUES:-}" ;;
esac
`

// Runs the real report step against a stub gh: only the exact main ref can access issues.
// On main, one issue is created or rewritten, the older title included, and nothing is ever commented.
func TestNightlyFailureRewritesOneIssue(t *testing.T) {
	t.Parallel()
	var nightly workflowFile
	readYAML(t, ".github/workflows/nightly-full.yml", &nightly)
	report := nightly.Jobs["report-failure"]
	if len(report.Steps) != 1 {
		t.Fatalf("report-failure has %d steps, want 1", len(report.Steps))
	}
	if !reflect.DeepEqual(report.Permissions, map[string]string{"issues": "write"}) {
		t.Errorf("report-failure permissions = %v, want issues: write only", report.Permissions)
	}
	script := report.Steps[0].Run
	if strings.Contains(script, "${{") {
		t.Error("the report step interpolates an expression into its script; pass it through env")
	}
	for _, tc := range []struct{ name, ref, issues, want string }{
		{"no open issue creates one", "refs/heads/main", "1\tSomething else\n", "--method POST repos/o/r/issues"},
		{"the open issue is rewritten", "refs/heads/main", "7\tOther\n9\tNightly full suite failed\n", "--method PATCH repos/o/r/issues/9"},
		{"the older title is taken over", "refs/heads/main", "12\tNightly console browser tests failed\n", "--method PATCH repos/o/r/issues/12"},
		{"case variant cannot access issues", "refs/heads/Main", "", ""},
		{"tag cannot access issues", "refs/tags/main", "", ""},
		{"empty ref cannot access issues", "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubDir := t.TempDir()
			if err := os.WriteFile(filepath.Join(stubDir, "gh"), []byte(stubGh), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
				t.Fatal(err)
			}
			log := filepath.Join(stubDir, "calls")
			cmd := exec.Command("bash", "-euo", "pipefail", "-c", script) // #nosec G204 -- the repository's own workflow step.
			cmd.Env = append(os.Environ(), "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log, "STUB_ISSUES="+strings.ReplaceAll(strings.ReplaceAll(tc.issues, "\t", "\\t"), "\n", "\\n"),
				"GITHUB_REF="+tc.ref, "GH_REPO=o/r", "RUN_URL=https://example.invalid/run", "RUN_ATTEMPT=1", "COMMIT=abc", "RACE_RESULT=failure", "READERS_RESULT=success", "HTTPAPI_RESULT=success", "SCHEMA_RESULT=success")
			for key, value := range report.Steps[0].Env {
				if !strings.Contains(value, "${{") {
					cmd.Env = append(cmd.Env, key+"="+value)
				}
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("report step: %v\n%s", err, out)
			}
			raw, err := os.ReadFile(log) // #nosec G304 -- stub-owned test temp file.
			if tc.want == "" {
				if !os.IsNotExist(err) {
					t.Fatalf("ref %q must not call gh; log error: %v, calls:\n%s", tc.ref, err, raw)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			calls := string(raw)
			if !strings.Contains(calls, tc.want) {
				t.Errorf("calls lack %q:\n%s", tc.want, calls)
			}
			if strings.Count(calls, "--method") != 1 || strings.Contains(calls, "/comments") {
				t.Errorf("want exactly one write and no comment:\n%s", calls)
			}
			if !strings.Contains(calls, "title=Nightly full suite failed") {
				t.Errorf("the issue must carry the current title:\n%s", calls)
			}
		})
	}
}
