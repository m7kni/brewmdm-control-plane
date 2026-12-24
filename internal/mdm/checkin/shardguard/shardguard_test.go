// Package shardguard keeps internal/mdm/checkin's test shards honest.
//
// That package is too large for one race-enabled test process: its database
// tests serialise on one PostgreSQL container and took 683 to 892 seconds on a
// gate host against the 900 second package watchdog. `just test-go` therefore
// runs it as several `go test -run` shards, each its own process with its own
// container and watchdog, concurrently with the other packages. A shard is a
// file under ../testdata/shards listing one top-level test per line. Unlike
// internal/httpapi, its tests cannot move to separate packages: they read
// unexported state, and the production code stays untouched.
//
// These guards live in their own package so the main `go test` run always
// covers them. A guard inside checkin would itself be a listed test, and
// deleting its line from a list would switch it off.
package shardguard

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	checkinDir = ".."
	shardDir   = "../testdata/shards"
	repoRoot   = "../../../.."
	checkinPkg = "github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
)

// TestShardsCoverEveryRunnableFunctionExactlyOnce fails when a function that
// `go test -run` selects (Test, Example or Fuzz) is in no list, in two lists,
// or when a list names one that does not exist (the pattern would match
// nothing and pass), and when a list line differs from its trimmed form.
func TestShardsCoverEveryRunnableFunctionExactlyOnce(t *testing.T) {
	defined := runnableFunctions(t)
	shards := shardMembers(t)
	if len(shards) < 2 {
		t.Fatalf("%s holds %d shards, want at least 2", shardDir, len(shards))
	}
	owner := map[string]string{}
	for shard, names := range shards {
		if len(names) == 0 {
			t.Errorf("%s lists nothing, so its process would run nothing", shard)
		}
		for _, name := range names {
			if _, ok := defined[name]; !ok {
				t.Errorf("%s lists %s, which is not a top-level Test, Example or Fuzz function in the package", shard, name)
			}
			if previous, ok := owner[name]; ok {
				t.Errorf("%s is listed in both %s and %s", name, previous, shard)
			}
			owner[name] = shard
		}
	}
	var missing []string
	for name, file := range defined {
		if _, ok := owner[name]; !ok {
			missing = append(missing, name+" ("+file+")")
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("in no shard, so the gate would not run them; list each in one file under %s:\n%s", shardDir, strings.Join(missing, "\n"))
	}
}

// TestTestGoRecipeRunsEveryShardAndNotThePackageWhole drives the real
// `just test-go` recipe against a stub `go` on PATH, so it checks what the
// recipe does rather than what its text says: the main run leaves the package
// out, each shard gets exactly its list as an anchored -run alternation
// (whitespace stripped), a failing shard, a failing main run or a failing
// package discovery fails the recipe, and a failed package stops the run at
// once unless GATE_FAIL_FAST=0.
func TestTestGoRecipeRunsEveryShardAndNotThePackageWhole(t *testing.T) {
	realShards := shardMembers(t)
	wantPatterns := map[string]bool{}
	for _, names := range realShards {
		wantPatterns["^("+strings.Join(names, "|")+")$"] = true
	}

	t.Run("real lists", func(t *testing.T) {
		result := runRecipe(t, nil)
		if result.err != nil {
			t.Fatalf("recipe failed: %v\n%s", result.err, result.output)
		}
		result.requireShape(t, wantPatterns)
	})

	t.Run("whitespace in a list is stripped", func(t *testing.T) {
		dir := t.TempDir()
		write(t, filepath.Join(dir, "a.txt"), "# comment\n  TestAlpha \t\r\nTestBeta\r\n\n")
		write(t, filepath.Join(dir, "b.txt"), "\tTestGamma  \n")
		result := runRecipe(t, []string{"--set", "checkin_shard_dir", dir})
		if result.err != nil {
			t.Fatalf("recipe failed: %v\n%s", result.err, result.output)
		}
		result.requireShape(t, map[string]bool{"^(TestAlpha|TestBeta)$": true, "^(TestGamma)$": true})
	})

	t.Run("a failing shard fails the recipe", func(t *testing.T) {
		failing := ""
		for _, names := range realShards {
			failing = names[0]
		}
		result := runRecipe(t, nil, "STUB_FAIL_SHARD="+failing)
		if result.err == nil {
			t.Fatalf("recipe passed although a shard failed\n%s", result.output)
		}
		if !strings.Contains(result.output, "STUB-FAIL") {
			t.Errorf("failing shard log is missing from the output\n%s", result.output)
		}
	})

	t.Run("a failing main run fails the recipe", func(t *testing.T) {
		if result := runRecipe(t, nil, "STUB_FAIL_MAIN=1"); result.err == nil {
			t.Fatalf("recipe passed although the main run failed\n%s", result.output)
		}
	})

	t.Run("a failed package stops the main run at once and starts no shard", func(t *testing.T) {
		began := time.Now()
		result := runRecipe(t, nil, "STUB_FAILPKG_MAIN=hang")
		if result.err == nil {
			t.Fatalf("recipe passed although a package failed\n%s", result.output)
		}
		// The stub main run keeps going for 20 s after its FAIL line, as go test does while the
		// other packages run: a recipe that waited for it has not failed fast.
		if elapsed := time.Since(began); elapsed > 10*time.Second {
			t.Errorf("recipe took %v after a FAIL line; it must stop the main run", elapsed.Round(time.Second))
		}
		if got := len(result.shardRuns()); got != 0 {
			t.Errorf("%d shards started after a package failed\n%s", got, result.output)
		}
		if !strings.Contains(result.output, "test-go: fail fast: github.com/m7kni/brewmdm-control-plane/stub/other failed") {
			t.Errorf("fail-fast notice missing\n%s", result.output)
		}
	})

	t.Run("GATE_FAIL_FAST=0 runs every shard after a failed package", func(t *testing.T) {
		result := runRecipe(t, nil, "STUB_FAILPKG_MAIN=1", "GATE_FAIL_FAST=0")
		if result.err == nil {
			t.Fatalf("recipe passed although a package failed\n%s", result.output)
		}
		if got := len(result.shardRuns()); got != len(realShards) {
			t.Errorf("shards run with fail-fast off = %d, want %d\n%s", got, len(realShards), result.output)
		}
	})

	t.Run("a failed package listing stops before any shard starts", func(t *testing.T) {
		result := runRecipe(t, nil, "STUB_LIST_FAIL=1")
		if result.err == nil {
			t.Fatalf("recipe passed although package discovery failed\n%s", result.output)
		}
		if len(result.shardRuns()) != 0 {
			t.Errorf("shards started before discovery succeeded\n%s", result.output)
		}
	})

	t.Run("a run cancelled during the main run stops it and starts no shard", func(t *testing.T) {
		result := runRecipe(t, nil, "STUB_HANG_MAIN=1", "STUB_CANCEL=1")
		if result.err == nil {
			t.Fatalf("recipe passed although it was cancelled\n%s", result.output)
		}
		if got := len(result.shardRuns()); got != 0 {
			t.Errorf("%d shards started although the main run had not finished\n%s", got, result.output)
		}
		if got := strings.Count(result.output, "(not started)"); got != len(realShards) {
			t.Errorf("shards reported as not started = %d, want %d\n%s", got, len(realShards), result.output)
		}
	})
}

type recipeResult struct {
	output string
	calls  []string
	events []string
	err    error
}

func (r recipeResult) shardRuns() []string {
	var runs []string
	for _, call := range r.calls {
		if strings.HasPrefix(call, "test ./internal/mdm/checkin ") {
			runs = append(runs, call)
		}
	}
	return runs
}

// requireShape checks the recorded go invocations: one main run that names
// neither ./... nor the checkin package, and one shard run per wanted pattern.
func (r recipeResult) requireShape(t *testing.T, wantPatterns map[string]bool) {
	t.Helper()
	var mains []string
	for _, call := range r.calls {
		if strings.HasPrefix(call, "test ") && !strings.HasPrefix(call, "test ./internal/mdm/checkin ") {
			mains = append(mains, call)
		}
	}
	if len(mains) != 1 {
		t.Fatalf("main go test runs = %d, want 1\n%s", len(mains), strings.Join(r.calls, "\n"))
	}
	if strings.Contains(mains[0], checkinPkg) || strings.Contains(mains[0], "./...") || !strings.Contains(mains[0], "stub/other") {
		t.Errorf("main run must list the other packages and not the checkin package or ./...: %s", mains[0])
	}
	// Ordering: the shards add their race binaries and databases to the CI runner, so none may
	// start before the main run has finished.
	mainEnd := -1
	shardStarts := 0
	for i, event := range r.events {
		switch event {
		case "main-end":
			mainEnd = i
		case "shard-start":
			shardStarts++
			if mainEnd < 0 {
				t.Errorf("a shard started before the main run finished: events %v", r.events)
			}
		}
	}
	if mainEnd < 0 || shardStarts != len(wantPatterns) {
		t.Errorf("events %v: want main-end and %d shard-start", r.events, len(wantPatterns))
	}
	if !strings.Contains(mains[0]+" ", " -race ") || !strings.Contains(mains[0]+" ", " -timeout=15m ") {
		t.Errorf("main run lost -race or the 15m watchdog: %s", mains[0])
	}
	got := map[string]bool{}
	for _, run := range r.shardRuns() {
		_, pattern, ok := strings.Cut(run, " -run ")
		if !ok {
			t.Errorf("shard run without -run: %s", run)
			continue
		}
		if !strings.Contains(run, " -race ") || !strings.Contains(run, " -timeout=15m ") {
			t.Errorf("shard run lost -race or the 15m watchdog: %s", run)
		}
		got[pattern] = true
	}
	for pattern := range wantPatterns {
		if !got[pattern] {
			t.Errorf("no shard ran with -run %s", pattern)
		}
	}
	if len(got) != len(wantPatterns) {
		t.Errorf("shard runs = %v, want patterns %v", got, wantPatterns)
	}
}

// runRecipe runs `just --no-deps test-go` from the repository root with a stub
// go first on PATH. The stub records its arguments and fails on demand.
func runRecipe(t *testing.T, justArgs []string, env ...string) recipeResult {
	t.Helper()
	if _, err := exec.LookPath("just"); err != nil {
		t.Fatalf("just is required to check the test-go recipe: %v", err)
	}
	stubDir := t.TempDir()
	logPath := filepath.Join(stubDir, "calls.log")
	if err := os.Mkdir(logPath+".calls", 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(stubDir, "go"), stubGo)
	if err := os.Chmod(filepath.Join(stubDir, "go"), 0o700); err != nil { // #nosec G302 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	args := append([]string{"--no-deps"}, justArgs...)
	args = append(args, "test-go")
	cmd := exec.Command("just", args...) // #nosec G204 G702 -- fixed program; arguments are test-controlled literals.
	cmd.Dir = repoRoot
	// Keep the caller's environment (TMPDIR matters: just writes the recipe script there, and
	// a gate run's /tmp is not executable) but not GOFLAGS, which the justfile refuses to extend
	// when it already carries -tags.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOFLAGS=") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "STUB_") && !strings.HasPrefix(kv, "GATE_FAIL_FAST=") && !strings.HasPrefix(kv, "GO_TEST_TIMEOUT=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+logPath)
	cmd.Env = append(cmd.Env, env...)
	cancelAt := 0
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "STUB_CANCEL="); ok {
			cancelAt, _ = strconv.Atoi(v)
		}
	}
	cancel := cancelAt > 0
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	var children []int
	var signalled time.Time
	if cancel {
		// Signal the recipe's bash alone, as a cancelling runner may, once the stub processes in
		// the stage under test have each started a child. Whatever the recipe leaves behind then survives.
		want := cancelAt
		deadline := time.Now().Add(30 * time.Second)
		for len(pidLines(readFile(logPath+".children"))) < want && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		recipe := pidLines(readFile(logPath + ".recipe"))
		if len(recipe) == 0 {
			t.Fatal("no stub reported its parent, so the recipe process is unknown")
		}
		children = pidLines(readFile(logPath + ".children"))
		signalled = time.Now()
		_ = syscall.Kill(recipe[0], syscall.SIGTERM)
	}
	err := cmd.Wait()
	// The stub children sleep 20 s: a recipe that waits for them has not stopped them.
	if cancel && time.Since(signalled) > 10*time.Second {
		t.Errorf("the cancelled recipe took %v to exit; it must stop its shards, not wait for them", time.Since(signalled).Round(time.Second))
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	var calls []string
	files, err2 := filepath.Glob(logPath + ".calls/*")
	if err2 != nil {
		t.Fatal(err2)
	}
	for _, file := range files {
		if line := strings.TrimSpace(readFile(file)); line != "" {
			calls = append(calls, line)
		}
	}
	for _, pid := range children {
		deadline := time.Now().Add(10 * time.Second)
		for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if syscall.Kill(pid, 0) == nil {
			t.Errorf("process %d started by the cancelled recipe is still running: the recipe leaves test binaries and their containers behind", pid)
		}
	}
	if len(calls) == 0 {
		t.Fatalf("the recipe never reached go, so nothing below would test it:\n%s", out.String())
	}
	return recipeResult{output: out.String(), calls: calls, events: strings.Fields(readFile(logPath + ".events")), err: err}
}

// stubGo stands in for the go command. `go list` names the checkin package
// among two others. A shard run (package ./internal/mdm/checkin) prints a line
// and fails when STUB_FAIL_SHARD appears in its -run pattern; the main run
// fails or hangs on request.
const stubGo = `#!/usr/bin/env bash
# hang runs $1 in a child that then sleeps 20 s, and waits for it.
# Bash ignores INT in background jobs without job control. On Linux, reset
# INT so this stand-in can stop on the first signal like testdb.Main, without
# starting a new process group. The macOS recipe still stops its group with TERM.
# The recipe sends INT once, so nothing may invite it before the reset: the child
# itself runs $1, which reports it or prints the line that makes the recipe stop.
hang() {
    local child=(bash -c "$1; exec sleep 20")
    if [[ $OSTYPE == linux* ]]; then child=(env --default-signal=INT "${child[@]}"); fi
    "${child[@]}" &
    wait
}
# One file per call: the shard command lines are longer than an atomic append, and shards start together.
echo "$*" > "$STUB_LOG.calls/$$"
case "$1" in
list)
    [ -z "${STUB_LIST_FAIL:-}" ] || exit 1
    printf '%s\n' github.com/m7kni/brewmdm-control-plane/stub/other github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin github.com/m7kni/brewmdm-control-plane/stub/another
    ;;
test)
    if [ "$2" = ./internal/mdm/checkin ]; then
        echo shard-start >> "$STUB_LOG.events"
        echo STUB-SHARD-OUTPUT
        if [ -n "${STUB_FAIL_SHARD:-}" ] && [[ "$*" == *"$STUB_FAIL_SHARD"* ]]; then echo STUB-FAIL; exit 1; fi
        if [ -n "${STUB_HANG_SHARDS:-}" ]; then
            # Like go test and its test binary: a child that outlives a signal sent to the parent alone.
            echo $PPID >> "$STUB_LOG.recipe"
            hang 'echo $$ >> "$STUB_LOG.children"'
        fi
        exit 0
    fi
    echo main-start >> "$STUB_LOG.events"
    if [ -n "${STUB_FAILPKG_MAIN:-}" ]; then
        # go test prints a package's FAIL line when that package ends and carries on with the rest.
        fail_line() { printf 'FAIL\tgithub.com/m7kni/brewmdm-control-plane/stub/other\t0.010s\n'; }
        export -f fail_line
        if [ "$STUB_FAILPKG_MAIN" = hang ]; then hang fail_line; else fail_line; fi
        echo main-end >> "$STUB_LOG.events"
        exit 1
    fi
    # Long enough for a shard started beside the main run to log its start first.
    sleep 0.4
    if [ -n "${STUB_HANG_MAIN:-}" ]; then
        echo $PPID >> "$STUB_LOG.recipe"
        hang 'echo $$ >> "$STUB_LOG.children"'
    fi
    echo main-end >> "$STUB_LOG.events"
    [ -z "${STUB_FAIL_MAIN:-}" ] || exit 1
    ;;
esac
`

// runnableFunctions maps each top-level Test, Example or Fuzz function
// declared in the checkin package's test files to its file. Files are parsed,
// not matched by text, so a commented-out or string-embedded name does not
// count. -run selects all three kinds.
func runnableFunctions(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(checkinDir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no checkin test files found")
	}
	defined := map[string]string{}
	for _, path := range paths {
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !isRunnableName(fn.Name.Name) {
				continue
			}
			if fn.Name.Name == "TestMain" {
				// The one TestMain allowed is testdb's hook, which must run in every
				// shard: each shard is its own binary with its own container to stop.
				if !isTestdbMainHook(fn) {
					t.Errorf("%s: TestMain would run in every shard; only `func TestMain(m *testing.M) { testdb.Main(m) }` may", path)
				}
				continue
			}
			defined[fn.Name.Name] = filepath.Base(path)
		}
	}
	return defined
}

// isRunnableName follows go test: a prefix not followed by a lower-case letter.
func isRunnableName(name string) bool {
	for _, prefix := range []string{"Test", "Example", "Fuzz"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			r, _ := utf8.DecodeRuneInString(rest)
			return rest == "" || !unicode.IsLower(r)
		}
	}
	return false
}

// shardMembers reads each shard list: one name per line, # comments and empty
// lines allowed, and no line that differs from its trimmed form. The recipe
// strips whitespace too, but a list the guard accepts must be one the pattern
// reads exactly.
func shardMembers(t *testing.T) map[string][]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(shardDir, "*.txt"))
	if err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(shardDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(paths) {
		t.Errorf("%s holds %d entries but %d *.txt lists; the recipe reads only *.txt", shardDir, len(entries), len(paths))
	}
	shards := map[string][]string{}
	for _, path := range paths {
		var names []string
		for n, line := range strings.Split(readFile(path), "\n") {
			if line != strings.TrimSpace(line) {
				t.Errorf("%s:%d: %q has leading or trailing whitespace (CR included)", path, n+1, line)
				continue
			}
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if !isRunnableName(line) || strings.ContainsAny(line, " \t|()^$.*+?[]{}\\/") {
				t.Errorf("%s:%d: %q is not a bare top-level Test, Example or Fuzz name", path, n+1, line)
				continue
			}
			names = append(names, line)
		}
		shards[filepath.Base(path)] = names
	}
	return shards
}

// pidLines parses a file of process ids, one per line.
func pidLines(content string) []int {
	var pids []int
	for _, line := range strings.Fields(content) {
		if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

func readFile(path string) string {
	raw, err := os.ReadFile(path) // #nosec G304 -- fixed test paths.
	if err != nil {
		return ""
	}
	return string(raw)
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// isTestdbMainHook reports whether fn is exactly
// `func TestMain(m *testing.M) { testdb.Main(m) }`.
func isTestdbMainHook(fn *ast.FuncDecl) bool {
	if fn.Body == nil || len(fn.Body.List) != 1 || fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return false
	}
	param := fn.Type.Params.List[0].Names[0].Name
	stmt, ok := fn.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := stmt.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Main" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	arg, argOK := call.Args[0].(*ast.Ident)
	return ok && pkg.Name == "testdb" && argOK && arg.Name == param
}
