package gaterecipe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const modulePath = "github.com/m7kni/brewmdm-control-plane"

// fastFixture is a throwaway git repository holding a small Go module that carries this
// module's path, so the recipe's declared whole packages and checkin match real import paths.
// Dependency shape: leaf <- mid <- top; xtest and testonly import leaf from their tests only;
// cmd/brewmdmd (a declared whole package) imports shared; everything else stands alone.
type fastFixture struct {
	dir string
}

var fastSources = map[string]string{
	"internal/leaf/leaf.go":           "package leaf\n\nconst X = 1\n",
	"internal/mid/mid.go":             "package mid\n\nimport \"" + modulePath + "/internal/leaf\"\n\nvar Y = leaf.X\n",
	"internal/top/top.go":             "package top\n\nimport \"" + modulePath + "/internal/mid\"\n\nvar Z = mid.Y\n",
	"internal/xtest/x.go":             "package xtest\n",
	"internal/xtest/x_test.go":        "package xtest_test\n\nimport (\n\t\"testing\"\n\n\t\"" + modulePath + "/internal/leaf\"\n)\n\nfunc TestX(t *testing.T) { _ = leaf.X }\n",
	"internal/testonly/t.go":          "package testonly\n",
	"internal/testonly/t_test.go":     "package testonly\n\nimport (\n\t\"testing\"\n\n\t\"" + modulePath + "/internal/leaf\"\n)\n\nfunc TestT(t *testing.T) { _ = leaf.X }\n",
	"internal/shared/shared.go":       "package shared\n\nconst S = 1\n",
	"internal/httpapi/httpapi.go":     "package httpapi\n",
	"internal/mdm/checkin/checkin.go": "package checkin\n",
	"internal/noweight/noweight.go":   "package noweight\n",
	"internal/heavy/heavy.go":         "package heavy\n",
	"internal/unrelated/unrelated.go": "package unrelated\n",
	"internal/p1/p1.go":               "package p1\n",
	"internal/p2/p2.go":               "package p2\n",
	"internal/p3/p3.go":               "package p3\n",
	"cmd/brewmdmd/main.go":            "package main\n\nimport \"" + modulePath + "/internal/shared\"\n\nfunc main() { _ = shared.S }\n",
	"cmd/brewmdmd/main_test.go": "package main\n\nimport \"testing\"\n\n" +
		"func TestBrewmdmdFixtureA(t *testing.T) {}\n" +
		"func TestBrewmdmdFixtureB(t *testing.T) {}\n" +
		"func TestBrewmdmdFixtureC(t *testing.T) {}\n" +
		"func TestBrewmdmdFixtureD(t *testing.T) {}\n" +
		"func TestBrewmdmdFixtureE(t *testing.T) {}\n",
	"db/schema/001.sql":                "select 1;\n",
	"db/migrations/002.sql":            "select 2;\n",
	"internal/leaf/test data/seed.txt": "seed\n",
	"README.md":                        "readme\n",
}

func pkg(name string) string { return modulePath + "/" + name }

// newFastFixture writes the module, the weights table and an initial commit. When withOrigin is
// set, refs/remotes/origin/main points at that commit, so the merge base exists.
func newFastFixture(t *testing.T, weights map[string]float64, withOrigin bool) *fastFixture {
	t.Helper()
	f := &fastFixture{dir: t.TempDir()}
	write(t, filepath.Join(f.dir, "go.mod"), "module "+modulePath+"\n\ngo 1.21\n")
	for path, body := range fastSources {
		f.put(t, path, body)
	}
	var table strings.Builder
	table.WriteString("# fixture weights\n")
	for name, seconds := range weights {
		fmt.Fprintf(&table, "%v\t%s\n", seconds, pkg(name))
	}
	f.put(t, "internal/gaterecipe/go-package-seconds.tsv", table.String())
	f.git(t, "init", "-q", "-b", "main")
	// Persisted too, so the git commands that go and the recipe run in this repository are bound
	// by the same settings as the ones the helper starts.
	f.git(t, "config", "--local", "gc.auto", "0")
	f.git(t, "config", "--local", "maintenance.auto", "false")
	f.git(t, "config", "--local", "gc.autoDetach", "false")
	f.git(t, "add", "-A")
	f.git(t, "commit", "-q", "-m", "initial")
	if withOrigin {
		f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
	}
	return f
}

func (f *fastFixture) put(t *testing.T, path, body string) {
	t.Helper()
	full := filepath.Join(f.dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		t.Fatal(err)
	}
	write(t, full, body)
}

// gitCmd is a git command in the fixture repository, isolated from the host's git configuration.
func (f *fastFixture) gitCmd(args ...string) *exec.Cmd {
	// gc.auto, maintenance.auto and gc.autoDetach keep every git command, the one that
	// initialises the repository included, from forking a detached maintenance process that
	// outlives it. See TestFastFixtureStartsNoBackgroundGit.
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "gc.autoDetach=false"}, args...)...) // #nosec G204 -- fixed program; test-controlled arguments.
	cmd.Dir = f.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	return cmd
}

func (f *fastFixture) git(t *testing.T, args ...string) {
	t.Helper()
	cmd := f.gitCmd(args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

// TestFastFixtureStartsNoBackgroundGit pins the fixture against git's detached auto maintenance.
// Every committing git command ends by running `git maintenance run --auto --detach`, which
// forks a session leader that keeps objects/maintenance.lock and keeps reading and removing
// files under .git/objects after the command has returned. t.TempDir cleanup can then race it
// and fail with "unlinkat .git/objects: directory not empty". The trace records every process
// git starts, so any maintenance child is a failure.
func TestFastFixtureStartsNoBackgroundGit(t *testing.T) {
	t.Parallel()
	f := newFastFixture(t, smallWeights, true)
	trace := filepath.Join(t.TempDir(), "trace2.json")
	f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
	cmd := f.gitCmd("add", "internal/unrelated/unrelated.go")
	cmd.Env = append(cmd.Env, "GIT_TRACE2_EVENT="+trace)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, out)
	}
	cmd = f.gitCmd("commit", "-q", "-m", "second")
	cmd.Env = append(cmd.Env, "GIT_TRACE2_EVENT="+trace)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(trace) // #nosec G304 -- test temp file.
	if err != nil {
		t.Fatalf("git wrote no trace: %v", err)
	}
	if !strings.Contains(string(raw), `"event":"start"`) {
		t.Fatalf("the trace holds no start event, so it observes nothing:\n%s", raw)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.Contains(line, `"maintenance"`) || strings.Contains(line, `"gc"`) || strings.Contains(line, `"daemonize"`) {
			t.Errorf("git started background maintenance in the fixture repository: %.300s", line)
		}
	}
	for key, want := range map[string]string{"gc.auto": "0", "maintenance.auto": "false", "gc.autodetach": "false"} {
		out, err := f.gitCmd("config", "--local", "--get", key).Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("repository config %s = %q (%v), want %q so no later git command starts background work", key, out, err, want)
		}
	}
}

type fastRun struct {
	output   string
	err      error
	selected []string
	tests    []string
	cgo      string
}

// stubFastGo delegates everything except `go test`, which it records instead of running.
const stubFastGo = `#!/usr/bin/env bash
if [ "$1" = test ]; then
    echo "$*" >> "$STUB_LOG"
    echo "${CGO_ENABLED:-unset}" >> "$STUB_LOG.cgo"
    if [ -n "${STUB_FAIL:-}" ]; then echo "FAIL stub"; exit 1; fi
    exit 0
fi
exec "$REAL_GO" "$@"
`

// run drives the real check-fast recipe body (`--no-deps`: the cheap legs are other recipes) from
// the fixture repository, with the real git and go, so the selection is the production one.
func (f *fastFixture) run(t *testing.T, env ...string) fastRun {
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
	if err := os.WriteFile(filepath.Join(stubDir, "go"), []byte(stubFastGo), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	log := filepath.Join(stubDir, "tests.log")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, realJust, "--justfile", justfile, "--working-directory", f.dir, "--no-deps", "check-fast") // #nosec G204 -- fixed program; test-controlled arguments.
	cmd.Stdin = nil
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOFLAGS=") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "STUB_") && !strings.HasPrefix(kv, "GATE_TEST_P=") && !strings.HasPrefix(kv, "GO_TEST_TIMEOUT=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL_GO="+realGo, "STUB_LOG="+log, "GOTOOLCHAIN=local", "GOPROXY=off", "GOFLAGS=")
	cmd.Env = append(cmd.Env, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("recipe exceeded process bound: %v\n%s", ctx.Err(), out.String())
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	run := fastRun{output: out.String(), err: err}
	for _, line := range strings.Split(run.output, "\n") {
		if p, ok := strings.CutPrefix(line, "check-fast: selected "); ok {
			run.selected = append(run.selected, p)
		}
	}
	cgo, _ := os.ReadFile(log + ".cgo") // #nosec G304 -- stub-owned test temp file.
	run.cgo = strings.TrimSpace(string(cgo))
	raw, _ := os.ReadFile(log) // #nosec G304 -- stub-owned test temp file.
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line != "" {
			run.tests = append(run.tests, line)
		}
	}
	return run
}

func (r fastRun) wantSelected(t *testing.T, names ...string) {
	t.Helper()
	var want []string
	for _, n := range names {
		want = append(want, pkg(n))
	}
	if !equalSets(r.selected, want) {
		t.Errorf("selected %v, want %v\n%s", r.selected, want, r.output)
	}
}

func (r fastRun) wantLeftToCI(t *testing.T, why string) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("recipe failed: %v\n%s", r.err, r.output)
	}
	if len(r.tests) != 0 {
		t.Errorf("go test ran although CI should cover it: %v\n%s", r.tests, r.output)
	}
	if !strings.Contains(r.output, "Go tests left to CI") || !strings.Contains(r.output, why) {
		t.Errorf("output does not say why CI covers the tests (want %q)\n%s", why, r.output)
	}
}

func (r fastRun) wantRan(t *testing.T, names ...string) {
	t.Helper()
	if r.err != nil {
		t.Fatalf("recipe failed: %v\n%s", r.err, r.output)
	}
	var packages []string
	for _, n := range names {
		packages = append(packages, pkg(n))
	}
	if len(r.tests) != 1 {
		t.Fatalf("go test ran %d times, want once: %v\n%s", len(r.tests), r.tests, r.output)
	}
	if r.cgo != "1" {
		t.Errorf("go test ran with CGO_ENABLED=%s, want 1: the race detector needs cgo", r.cgo)
	}
	fields := strings.Fields(r.tests[0])
	const prefix = "test -race -timeout=15m -p 4"
	if got := strings.Join(fields[:min(len(fields), 5)], " "); got != prefix {
		t.Errorf("go test = %q, want it to start %q", r.tests[0], prefix)
	}
	if len(fields) < 5 || !equalSets(fields[5:], packages) {
		t.Errorf("go test packages = %v, want %v", fields[min(len(fields), 5):], packages)
	}
	if strings.Contains(r.tests[0], "./...") || strings.Contains(r.tests[0], "-run") {
		t.Errorf("go test must name exactly the selected packages: %q", r.tests[0])
	}
}

var smallWeights = map[string]float64{
	"internal/leaf": 5, "internal/mid": 7, "internal/top": 10, "internal/xtest": 3, "internal/testonly": 3,
	"internal/shared": 1, "internal/httpapi": 200, "internal/mdm/checkin": 1, "internal/heavy": 181,
	"internal/unrelated": 2, "internal/p1": 2, "internal/p2": 2, "internal/p3": 2,
}

func TestCheckFastRunsTheCheapLegsFirstAndInOrder(t *testing.T) {
	t.Parallel()
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(realJust, "--show", "check-fast") // #nosec G204 -- fixed program and arguments.
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("just --show check-fast: %v", err)
	}
	if !strings.Contains(string(out), "check-fast: fmt-check lint typecheck\n") {
		t.Errorf("check-fast must depend on fmt-check, lint, typecheck in that order:\n%s", out)
	}
	body := string(out[strings.Index(string(out), "#!/usr/bin/env bash"):])
	for _, forbidden := range []string{"_check-heavy", "just test-go ", "just check"} {
		if strings.Contains(body, forbidden) {
			t.Errorf("check-fast body mentions %q", forbidden)
		}
	}
}

func TestCheckFastSelectsChangedPackagesAndTheirImporters(t *testing.T) {
	t.Parallel()
	t.Run("a leaf edit selects its importers, transitively and through test imports", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		run := f.run(t)
		run.wantSelected(t, "internal/leaf", "internal/mid", "internal/top", "internal/xtest", "internal/testonly")
		run.wantRan(t, "internal/leaf", "internal/mid", "internal/top", "internal/xtest", "internal/testonly")
		if !strings.Contains(run.output, "weight 28 s") {
			t.Errorf("summary lacks the summed weight 28\n%s", run.output)
		}
	})
	t.Run("a middle edit does not select its dependency", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/mid/mid.go", "package mid\n\nimport \""+modulePath+"/internal/leaf\"\n\nvar Y = leaf.X + 1\n")
		run := f.run(t)
		run.wantSelected(t, "internal/mid", "internal/top")
		run.wantRan(t, "internal/mid", "internal/top")
	})
	t.Run("a standalone package selects only itself", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		run := f.run(t)
		run.wantSelected(t, "internal/unrelated")
		run.wantRan(t, "internal/unrelated")
	})
	t.Run("a go.work workspace with a second module still maps files to packages", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		// Untracked and ignored in the real repository; here they only change what `go list -m` prints.
		f.put(t, "other/go.mod", "module example.invalid/other\n\ngo 1.21\n")
		f.put(t, "other/other.go", "package other\n")
		f.put(t, "go.work", "go 1.21\n\nuse (\n\t.\n\t./other\n)\n")
		f.put(t, ".gitignore", "go.work\nother/\n")
		f.git(t, "add", ".gitignore")
		f.git(t, "commit", "-q", "-m", "ignore the workspace")
		f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		run := f.run(t)
		run.wantSelected(t, "internal/unrelated")
		run.wantRan(t, "internal/unrelated")
	})
	t.Run("a file name with spaces in a testdata style directory maps to its package", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/leaf/test data/a b.txt", "x\n")
		f.put(t, "internal/leaf/test data/seed.txt", "changed\n")
		run := f.run(t)
		run.wantSelected(t, "internal/leaf", "internal/mid", "internal/top", "internal/xtest", "internal/testonly")
	})
	t.Run("committed, staged, unstaged and untracked changes all count; ignored files do not", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/p1/p1.go", "package p1\n\nconst A = 1\n")
		f.git(t, "add", "-A")
		f.git(t, "commit", "-q", "-m", "committed")
		f.put(t, "internal/p2/p2.go", "package p2\n\nconst A = 1\n")
		f.git(t, "add", "-A")
		f.put(t, "internal/p3/p3.go", "package p3\n\nconst A = 1\n")
		f.put(t, "internal/unrelated/new file.go", "package unrelated\n")
		f.put(t, ".gitignore", "internal/ignored/\n")
		f.put(t, "internal/ignored/ignored.go", "package ignored\n")
		run := f.run(t)
		run.wantSelected(t, "internal/p1", "internal/p2", "internal/p3", "internal/unrelated")
		run.wantRan(t, "internal/p1", "internal/p2", "internal/p3", "internal/unrelated")
	})
	t.Run("only documentation changed runs no Go tests and says so", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "my notes.md", "notes\n")
		f.put(t, "README.md", "changed\n")
		run := f.run(t)
		if run.err != nil || len(run.tests) != 0 || len(run.selected) != 0 || !strings.Contains(run.output, "no Go package changed: no Go tests run") {
			t.Errorf("docs-only change: err %v tests %v selected %v\n%s", run.err, run.tests, run.selected, run.output)
		}
	})
	t.Run("a clean branch selects nothing", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		run := f.run(t)
		if run.err != nil || len(run.tests) != 0 || !strings.Contains(run.output, "change set 0 file(s)") {
			t.Errorf("clean branch: err %v tests %v\n%s", run.err, run.tests, run.output)
		}
	})
	t.Run("a failing test fails the recipe", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		run := f.run(t, "STUB_FAIL=1")
		if run.err == nil {
			t.Fatalf("recipe passed although go test failed\n%s", run.output)
		}
	})
}

func TestCheckFastLeavesTheTestsToCI(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		change map[string]string
		weight map[string]float64
		origin bool
		why    string
	}{
		{name: "schema", change: map[string]string{"db/schema/001.sql": "select 11;\n"}, why: "db/schema/001.sql"},
		{name: "new migration", change: map[string]string{"db/migrations/003.sql": "select 3;\n"}, why: "db/migrations/003.sql"},
		{name: "generated by file name", change: map[string]string{"internal/unrelated/types_generated.go": "package unrelated\n"}, why: "types_generated.go"},
		{name: "generated by header", change: map[string]string{"internal/unrelated/gen.go": "// Code generated by tool. DO NOT EDIT.\n\npackage unrelated\n"}, why: "is a generated file"},
		{name: "main command registry", change: map[string]string{"cmd/brewmdmd/main.go": "package main\n\nfunc main() { _ = 1 }\n"}, why: "cmd/brewmdmd/main.go"},
		{name: "http router", change: map[string]string{"internal/httpapi/router.go": "package httpapi\n"}, why: "internal/httpapi/router.go"},
		{name: "store", change: map[string]string{"internal/store/devicedb/queries.sql.go": "package devicedb\n"}, why: "internal/store/devicedb/queries.sql.go"},
		{name: "importer is a declared whole package", change: map[string]string{"internal/shared/shared.go": "package shared\n\nconst S = 2\n"}, why: "cmd/brewmdmd is a whole-package unit"},
		{name: "checkin", change: map[string]string{"internal/mdm/checkin/checkin.go": "package checkin\n\nconst A = 1\n"}, why: "internal/mdm/checkin is a whole-package unit"},
		{name: "package without a weight row", change: map[string]string{"internal/noweight/noweight.go": "package noweight\n\nconst A = 1\n"}, why: "internal/noweight has no row"},
		{name: "one heavy package", change: map[string]string{"internal/heavy/heavy.go": "package heavy\n\nconst A = 1\n"}, why: "the selected weight 181 s is over 180 s"},
		{name: "sum over the limit", change: map[string]string{"internal/leaf/leaf.go": "package leaf\n\nconst X = 2\n"}, weight: map[string]float64{"internal/leaf": 101, "internal/mid": 40, "internal/top": 20, "internal/xtest": 10, "internal/testonly": 10}, why: "the selected weight 181 s is over 180 s"},
		{name: "unknown change set", change: map[string]string{"internal/unrelated/unrelated.go": "package unrelated\n\nconst A = 1\n"}, why: "the change set is unknown"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			weights := smallWeights
			if tc.weight != nil {
				weights = tc.weight
			}
			f := newFastFixture(t, weights, tc.name != "unknown change set")
			for path, body := range tc.change {
				f.put(t, path, body)
			}
			f.run(t).wantLeftToCI(t, tc.why)
		})
	}
	t.Run("a host with no C compiler leaves the tests to CI", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		f.run(t, "CC=/nonexistent/brewmdm-no-cc").wantLeftToCI(t, "no C compiler")
	})
	t.Run("a host that exports CGO_ENABLED=0 still runs the race tests with cgo", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		f.run(t, "CGO_ENABLED=0").wantRan(t, "internal/unrelated")
	})
	t.Run("a sum exactly at the limit still runs", func(t *testing.T) {
		f := newFastFixture(t, map[string]float64{"internal/leaf": 100, "internal/mid": 40, "internal/top": 20, "internal/xtest": 10, "internal/testonly": 10}, true)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		f.run(t).wantRan(t, "internal/leaf", "internal/mid", "internal/top", "internal/xtest", "internal/testonly")
	})
	t.Run("fractional weights are summed, not rejected", func(t *testing.T) {
		weights := map[string]float64{"internal/leaf": 100.5, "internal/mid": 40.25, "internal/top": 20.25, "internal/xtest": 10, "internal/testonly": 9}
		f := newFastFixture(t, weights, true)
		f.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		run := f.run(t)
		run.wantRan(t, "internal/leaf", "internal/mid", "internal/top", "internal/xtest", "internal/testonly")
		if !strings.Contains(run.output, "weight 180 s") {
			t.Errorf("summary lacks the fractional sum 180\n%s", run.output)
		}
		weights["internal/testonly"] = 9.5
		g := newFastFixture(t, weights, true)
		g.put(t, "internal/leaf/leaf.go", "package leaf\n\nconst X = 2\n")
		g.run(t).wantLeftToCI(t, "the selected weight 180.5 s is over 180 s")
	})
	t.Run("a schema change beside a small package still runs nothing", func(t *testing.T) {
		f := newFastFixture(t, smallWeights, true)
		f.put(t, "db/schema/001.sql", "select 12;\n")
		f.put(t, "internal/unrelated/unrelated.go", "package unrelated\n\nconst A = 1\n")
		f.run(t).wantLeftToCI(t, "db/schema/001.sql")
	})
}
