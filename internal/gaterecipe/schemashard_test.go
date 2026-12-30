package gaterecipe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// partSelector is one partitioned package process: the top-level tests it names (-run), or every
// test but those it names (-skip).
type partSelector struct {
	skip  bool
	names []string
}

func (s partSelector) runs(name string) bool { return slices.Contains(s.names, name) != s.skip }

// partSelectors parses the partitioned package invocations, and fails on one that changes the
// package, the race detector, the watchdog or -p, or that selects anything but exact top-level test names.
func partSelectors(t *testing.T, pkgPath string, calls []string, timeout string) []partSelector {
	t.Helper()
	prefix := "test " + pkgPath + " -race -timeout=" + timeout + " -p 4 "
	names := regexp.MustCompile(`^\^\((Test\w+(?:\|Test\w+)*)\)\$$`)
	var selectors []partSelector
	for _, call := range calls {
		suffix, ok := strings.CutPrefix(call, prefix)
		if !ok {
			t.Fatalf("%s invocation changed package, race, timeout or -p: %q", pkgPath, call)
		}
		flag, pattern, _ := strings.Cut(suffix, " ")
		match := names.FindStringSubmatch(pattern)
		if (flag != "-run" && flag != "-skip") || match == nil {
			t.Fatalf("%s invocation does not select exact top-level test names: %q", pkgPath, call)
		}
		selectors = append(selectors, partSelector{skip: flag == "-skip", names: strings.Split(match[1], "|")})
	}
	return selectors
}

// packageParts evaluates a *_parts variable from the justfile and requires at least two parts.
func packageParts(t *testing.T, varName string) int {
	t.Helper()
	cmd := exec.Command("just", "--justfile", filepath.Join(repoRoot, "justfile"), "--evaluate", varName) // #nosec G204 -- fixed program and arguments.
	cmd.Env = recipeEnv()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("just --evaluate %s: %v", varName, err)
	}
	parts := len(strings.Fields(string(out)))
	if parts < 2 {
		t.Fatalf("%s is %q; package needs more than one process", varName, out)
	}
	return parts
}

func schemaParts(t *testing.T) int {
	t.Helper()
	return packageParts(t, "schema_parts")
}

// completePartSelectors requires calls to be the whole suite: one process per part, one of them the
// complement of all the others, so every test runs in exactly one process whatever its name.
func completePartSelectors(t *testing.T, pkgPath, partsVar string, calls []string, timeout string) []partSelector {
	t.Helper()
	selectors := partSelectors(t, pkgPath, calls, timeout)
	var named, skipped []string
	skips := 0
	for _, s := range selectors {
		if s.skip {
			skips++
			skipped = s.names
		} else {
			named = append(named, s.names...)
		}
	}
	parts := packageParts(t, partsVar)
	if len(selectors) != parts || skips != 1 || len(duplicates(named)) != 0 || !equalSets(named, skipped) {
		t.Fatalf("want %d processes, all but one naming distinct tests and one skipping exactly those, got %v", parts, calls)
	}
	return selectors
}

func completeSchemaSelectors(t *testing.T, calls []string, timeout string) []partSelector {
	t.Helper()
	return completePartSelectors(t, schemaPkg, "schema_parts", calls, timeout)
}

func assertPackageShardPartitionsCompiledSuite(t *testing.T, pkgPath, relDir, partsVar string) {
	t.Helper()
	inventory := filepath.Join(t.TempDir(), "packages")
	write(t, inventory, pkgPath+"\n")
	run := runTestGo(t, inventory, "")
	if run.err != nil {
		t.Fatalf("test-go: %v\n%s", run.err, run.output)
	}
	var calls []string
	for _, call := range run.calls {
		if strings.HasPrefix(call, "test ") {
			calls = append(calls, call)
		}
	}
	selectors := completePartSelectors(t, pkgPath, partsVar, calls, "15m")

	// Compiling the tagged race suite on a cold cache is separate from
	// listing it. Keep the short deadline on the executable itself.
	binary := filepath.Join(t.TempDir(), "suite.test")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-p", "2", "-race", "-tags=http2legacy", "-o", binary, "./"+relDir) // #nosec G204 -- fixed package and temporary test binary.
	build.Dir = repoRoot
	build.Env = append(recipeEnv("CGO_ENABLED="), "CGO_ENABLED=1")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("compile %s tests: %v\n%s", relDir, err, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, "-test.list", ".") // #nosec G204 -- just compiled the test binary above.
	cmd.Dir = filepath.Join(repoRoot, relDir)
	cmd.Env = build.Env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("list compiled %s tests: %v\n%s", relDir, err, out)
	}
	var compiled []string
	for _, name := range strings.Split(string(out), "\n") {
		if name == "" || strings.HasPrefix(name, "ok ") || strings.HasPrefix(name, "ok\t") {
			continue
		}
		compiled = append(compiled, name)
	}
	if dup := duplicates(compiled); len(dup) != 0 || len(compiled) < 100 {
		t.Fatalf("listed %d compiled tests in %s, duplicates %v; want the whole suite once", len(compiled), relDir, dup)
	}
	counts := make([]int, len(selectors))
	for _, name := range compiled {
		ran := 0
		for i, s := range selectors {
			if s.runs(name) {
				ran++
				counts[i]++
			}
		}
		if ran != 1 {
			t.Errorf("%s runs in %d %s processes, want exactly one", name, ran, relDir)
		}
	}
	for i, s := range selectors {
		for _, name := range s.names {
			if !slices.Contains(compiled, name) {
				t.Errorf("%s process %d names %s, which the package does not compile", relDir, i+1, name)
			}
		}
	}
	// Dealt evenly: a part that ends up with most of the suite is the watchdog problem again.
	if slices.Max(counts) > 2*slices.Min(counts) {
		t.Errorf("%s processes run %v of %d tests, want an even deal", relDir, counts, len(compiled))
	}
	t.Logf("partitioned %d compiled %s tests: %v", len(compiled), relDir, counts)
}

// A test-only change alters the compiled suite without selecting gaterecipe,
// which checks that suite against the actual selectors used by the race jobs.
func TestFastGateRequiresCompiledPartitions(t *testing.T) {
	t.Parallel()
	const list = "internal/gaterecipe/go-guard-tests.txt"
	guards, err := os.ReadFile(filepath.Join(repoRoot, list)) // #nosec G304 -- fixed repository file.
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ dir, pkg, guard string }{
		{"internal/schema", "schema", "TestSchemaShardPartitionsTheCompiledSuite"},
		{"cmd/brewmdmd", "main", "TestBrewmdmdShardPartitionsTheCompiledSuite"},
		{"internal/httpapi", "httpapi", "TestHTTPAPIShardPartitionsTheCompiledSuite"},
	} {
		t.Run(tc.pkg, func(t *testing.T) {
			f := newScopeFixture(t, smallWeights)
			f.put(t, list, string(guards))
			f.put(t, "internal/schema/schema.go", "package schema\n")
			f.git(t, "add", "--", list, "internal/schema/schema.go")
			f.git(t, "commit", "-q", "-m", "guard inventory")
			f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
			f.put(t, tc.dir+"/new_test.go", "package "+tc.pkg+"\n\nimport \"testing\"\n\nfunc TestNew(t *testing.T) {}\n")
			runScopeRecipe(t, f, "test-go-scope").wantTargeted(t, tc.dir)
			// The hosted targeted path runs the guards separately from the package.
			run := runScopeRecipe(t, f, "test-go-guards", "STUB_GUARD_MISSING="+tc.guard)
			if run.err == nil || !strings.Contains(run.output, tc.guard+" did not pass") {
				t.Errorf("the fast gate must reject a missing %s: %v\n%s", tc.guard, run.err, run.output)
			}
		})
	}
}

func TestSchemaShardPartitionsTheCompiledSuite(t *testing.T) {
	t.Parallel()
	assertPackageShardPartitionsCompiledSuite(t, schemaPkg, "internal/schema", "schema_parts")
}

func TestBrewmdmdShardPartitionsTheCompiledSuite(t *testing.T) {
	t.Parallel()
	assertPackageShardPartitionsCompiledSuite(t, brewmdmdPkg, "cmd/brewmdmd", "brewmdmd_parts")
}

func TestHTTPAPIShardPartitionsTheCompiledSuite(t *testing.T) {
	t.Parallel()
	assertPackageShardPartitionsCompiledSuite(t, httpapiPkg, "internal/httpapi", "httpapi_parts")
}
