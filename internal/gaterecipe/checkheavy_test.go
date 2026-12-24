// Package gaterecipe checks the behaviour of the justfile's gate recipes by
// running them against stub commands.
package gaterecipe

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

const repoRoot = "../.."

// TestCheckHeavyRunsTheHeavyLegsTogetherAndFailsFast drives the real
// `_check-heavy` recipe (the tail of `just check`) with a stub `just` on PATH
// standing in for each leg: every heavy leg runs once without re-running its
// dependencies, a passing gate prints the buffered legs, and the first failing
// leg stops the others instead of waiting for them.
func TestCheckHeavyRunsTheHeavyLegsTogetherAndFailsFast(t *testing.T) {
	legs := []string{"test-go", "other-leg", "image"}

	t.Run("all legs pass", func(t *testing.T) {
		t.Parallel()
		result := runCheckHeavy(t)
		if result.err != nil {
			t.Fatalf("recipe failed: %v\n%s", result.err, result.output)
		}
		for _, leg := range legs {
			if got := result.count("--no-deps " + leg); got != 1 {
				t.Errorf("leg %s ran %d times, want once with --no-deps\n%v", leg, got, result.calls)
			}
		}
		for _, leg := range []string{"other-leg", "image"} {
			if !strings.Contains(result.output, "STUB-OUTPUT "+leg) {
				t.Errorf("buffered output of %s missing\n%s", leg, result.output)
			}
		}
	})

	t.Run("a failing middle leg stops the others", func(t *testing.T) {
		t.Parallel()
		began := time.Now()
		result := runCheckHeavy(t, "STUB_FAIL=other-leg", "STUB_HANG=test-go image")
		if result.err == nil {
			t.Fatalf("recipe passed although other-leg failed\n%s", result.output)
		}
		if elapsed := time.Since(began); elapsed > 20*time.Second {
			t.Errorf("recipe took %v; the hung legs (30 s) were waited for, not stopped", elapsed.Round(time.Second))
		}
		if !strings.Contains(result.output, "check: fail fast: other-leg failed") || !strings.Contains(result.output, "STUB-FAIL other-leg") {
			t.Errorf("failure notice or the failing leg's output is missing\n%s", result.output)
		}
	})

	t.Run("the legs run concurrently", func(t *testing.T) {
		t.Parallel()
		began := time.Now()
		result := runCheckHeavy(t, "STUB_SLOW=4")
		if result.err != nil {
			t.Fatalf("recipe failed: %v\n%s", result.err, result.output)
		}
		// Three 4 s legs one after another take 12 s; together they finish inside one poll.
		if elapsed := time.Since(began); elapsed > 11*time.Second {
			t.Errorf("three 4 s legs took %v: they ran one after another", elapsed.Round(time.Second))
		}
	})

	t.Run("a failing leg stops the others", func(t *testing.T) {
		t.Parallel()
		began := time.Now()
		result := runCheckHeavy(t, "STUB_FAIL=image", "STUB_HANG=test-go other-leg")
		if result.err == nil {
			t.Fatalf("recipe passed although a leg failed\n%s", result.output)
		}
		if elapsed := time.Since(began); elapsed > 20*time.Second {
			t.Errorf("recipe took %v; the hung legs (30 s) were waited for, not stopped", elapsed.Round(time.Second))
		}
		if !strings.Contains(result.output, "check: fail fast: image failed") || !strings.Contains(result.output, "STUB-FAIL image") {
			t.Errorf("failure notice or the failing leg's output is missing\n%s", result.output)
		}
		for _, pid := range result.children {
			deadline := time.Now().Add(10 * time.Second)
			for syscall.Kill(pid, 0) == nil && time.Now().Before(deadline) {
				time.Sleep(50 * time.Millisecond)
			}
			if syscall.Kill(pid, 0) == nil {
				t.Errorf("process %d of a stopped leg is still running", pid)
			}
		}
		if len(result.children) != 2 {
			t.Errorf("hung legs recorded %d children, want 2", len(result.children))
		}
	})

	t.Run("a failing leg stops a nested process group in another leg", func(t *testing.T) {
		t.Parallel()
		began := time.Now()
		result := runCheckHeavy(t, "STUB_FAIL=image", "STUB_NESTED=test-go")
		// A surviving nested child holds the recipe's output open until its 30 s sleep ends.
		if elapsed := time.Since(began); elapsed > 20*time.Second {
			t.Errorf("recipe output stayed open %v: the nested group outlived the gate", elapsed.Round(time.Second))
		}
		if result.err == nil {
			t.Fatalf("recipe passed although a leg failed\n%s", result.output)
		}
		if len(result.children) != 1 {
			t.Fatalf("nested leg recorded %d children, want 1\n%s", len(result.children), result.output)
		}
		// The recipe has returned; a nested child still running now outlives the gate (in test-go:
		// go test, its race binaries and their PostgreSQL containers).
		time.Sleep(500 * time.Millisecond)
		if syscall.Kill(result.children[0], 0) == nil {
			t.Errorf("process %d in the nested group outlived the stopped gate", result.children[0])
		}
	})

	t.Run("a failing test-go stops the others", func(t *testing.T) {
		t.Parallel()
		began := time.Now()
		result := runCheckHeavy(t, "STUB_FAIL=test-go", "STUB_HANG=other-leg image")
		if result.err == nil {
			t.Fatalf("recipe passed although test-go failed\n%s", result.output)
		}
		if elapsed := time.Since(began); elapsed > 20*time.Second {
			t.Errorf("recipe took %v; the hung legs (30 s) were waited for, not stopped", elapsed.Round(time.Second))
		}
		if !strings.Contains(result.output, "check: fail fast: test-go failed") {
			t.Errorf("failure notice missing\n%s", result.output)
		}
	})

	t.Run("legs get the caller's GOFLAGS", func(t *testing.T) {
		t.Parallel()
		result := runCheckHeavy(t, "GOFLAGS=-count=1")
		if result.err != nil {
			t.Fatalf("recipe failed: %v\n%s", result.err, result.output)
		}
		for _, call := range result.calls {
			if !strings.Contains(call, "GOFLAGS=[-count=1]") {
				t.Errorf("leg call %q: want the caller's GOFLAGS alone", call)
			}
		}
	})

	t.Run("GATE_HEAVY_SERIAL runs the legs in order and stops at the first failure", func(t *testing.T) {
		t.Parallel()
		result := runCheckHeavy(t, "GATE_HEAVY_SERIAL=1", "STUB_FAIL=test-go")
		if result.err == nil {
			t.Fatalf("recipe passed although a leg failed\n%s", result.output)
		}
		if result.count("--no-deps test-go") != 1 || len(result.calls) != 1 {
			t.Errorf("serial calls = %v, want test-go alone", result.calls)
		}
	})

	t.Run("GATE_HEAVY_SERIAL stops at a failing middle leg", func(t *testing.T) {
		t.Parallel()
		result := runCheckHeavy(t, "GATE_HEAVY_SERIAL=1", "STUB_FAIL=other-leg")
		if result.err == nil {
			t.Fatalf("recipe passed although other-leg failed\n%s", result.output)
		}
		if result.count("--no-deps test-go") != 1 || result.count("--no-deps other-leg") != 1 || len(result.calls) != 2 {
			t.Errorf("serial calls = %v, want test-go and other-leg alone", result.calls)
		}
	})

	t.Run("GATE_HEAVY_SERIAL preserves a leg's interrupt status", func(t *testing.T) {
		t.Parallel()
		for _, status := range []int{128, 130} {
			t.Run(strconv.Itoa(status), func(t *testing.T) {
				t.Parallel()
				result := runCheckHeavy(t, "GATE_HEAVY_SERIAL=1", "STUB_FAIL=other-leg", "STUB_FAIL_EXIT="+strconv.Itoa(status))
				var exit *exec.ExitError
				if !errors.As(result.err, &exit) || exit.ExitCode() != status {
					t.Errorf("recipe error = %v, want exit %d\n%s", result.err, status, result.output)
				}
				if result.count("--no-deps other-leg") != 1 || result.count("--no-deps image") != 0 {
					t.Errorf("serial calls = %v, want other-leg once and no image", result.calls)
				}
			})
		}
	})
}

func TestCheckHeavyDefaultsToGoAndImage(t *testing.T) {
	result := runCheckHeavyLegs(t, "")
	if result.err != nil {
		t.Fatalf("recipe failed: %v\n%s", result.err, result.output)
	}
	for _, leg := range []string{"test-go", "image"} {
		if result.count("--no-deps "+leg) != 1 {
			t.Errorf("default legs: %s ran %d times, want once: %v", leg, result.count("--no-deps "+leg), result.calls)
		}
	}
	if len(result.calls) != 2 {
		t.Errorf("default calls = %v, want only test-go and image", result.calls)
	}
	show := func(recipe string) ([]byte, error) {
		cmd := exec.Command("just", "--show", recipe) // #nosec G204 -- fixed program and test-controlled recipe.
		cmd.Env = recipeEnv()
		return cmd.CombinedOutput()
	}
	shown, err := show("check-without-go")
	if err != nil {
		t.Fatalf("just --show check-without-go: %v\n%s", err, shown)
	}
	if !strings.Contains(string(shown), "_check-heavy 'image'") {
		t.Errorf("check-without-go must leave only the image to the heavy legs: the fast set's browser leg is the smoke\n%s", shown)
	}
	shown, err = show("check-full-without-go")
	if err != nil {
		t.Fatalf("just --show check-full-without-go: %v\n%s", err, shown)
	}
	if !strings.Contains(string(shown), "check-full-without-go: check-without-go") {
		t.Errorf("check-full-without-go must share the non-Go legs with check-without-go:\n%s", shown)
	}
	shown, err = show("check")
	if err != nil {
		t.Fatalf("just --show check: %v\n%s", err, shown)
	}
	if !strings.Contains(string(shown), `(_check-heavy "test-go-fast image")`) {
		t.Errorf("check must run the fast Go set and the image as its heavy legs:\n%s", shown)
	}
}

type heavyResult struct {
	output   string
	calls    []string
	children []int
	err      error
}

func (r heavyResult) count(fragment string) int {
	n := 0
	for _, call := range r.calls {
		if strings.Contains(call, fragment) {
			n++
		}
	}
	return n
}

// runCheckHeavy adds a third stub leg so tests can exercise a failure in the middle.
func runCheckHeavy(t *testing.T, env ...string) heavyResult {
	t.Helper()
	return runCheckHeavyLegs(t, "test-go other-leg image", env...)
}

// runCheckHeavyLegs runs the recipe with the given legs; an empty string takes the recipe's default.
func runCheckHeavyLegs(t *testing.T, legs string, env ...string) heavyResult {
	t.Helper()
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatalf("just is required to check the gate recipes: %v", err)
	}
	stubDir := t.TempDir()
	logPath := filepath.Join(stubDir, "calls")
	if err := os.Mkdir(logPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubDir, "just"), []byte(stubJust), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	args := []string{"--no-deps", "_check-heavy"}
	if legs != "" {
		args = append(args, legs)
	}
	cmd := exec.Command(realJust, args...) // #nosec G204 -- fixed program; test-controlled arguments.
	cmd.Dir = repoRoot
	cmd.Env = append(recipeEnv("PATH=", "STUB_", "GATE_HEAVY_SERIAL=", "GO_TEST_TIMEOUT="),
		"PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+logPath)
	cmd.Env = append(cmd.Env, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	err = cmd.Wait()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	var calls []string
	files, globErr := filepath.Glob(filepath.Join(logPath, "*"))
	if globErr != nil {
		t.Fatal(globErr)
	}
	for _, file := range files {
		raw, readErr := os.ReadFile(file) // #nosec G304 -- files the stub wrote in a test temp dir.
		if readErr != nil {
			t.Fatal(readErr)
		}
		calls = append(calls, strings.TrimSpace(string(raw)))
	}
	var children []int
	raw, _ := os.ReadFile(logPath + ".children") // #nosec G304 -- a file the stub wrote in a test temp dir.
	for _, field := range strings.Fields(string(raw)) {
		if pid, convErr := strconv.Atoi(field); convErr == nil && pid > 0 {
			children = append(children, pid)
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
		}
	}
	return heavyResult{output: out.String(), calls: calls, children: children, err: err}
}

// stubJust stands in for the inner `just --no-deps <leg>` calls. It records
// each call, prints a marker, and per STUB_FAIL / STUB_HANG (space-separated
// leg names) fails or keeps a child running for 30 s, as a test binary would.
// STUB_FAIL_EXIT overrides failure status 1.
const stubJust = `#!/usr/bin/env bash
# Like foreground test binaries, the background sleep must receive INT.
# Without job control bash starts background commands with INT ignored.
set -m
echo "$* GOFLAGS=[$GOFLAGS]" > "$STUB_LOG/$$"
leg="${@: -1}"
echo "STUB-OUTPUT $leg"
if [ -n "${STUB_ORPHAN_BIN:-}${STUB_STOP_LATE:-}" ]; then
    case "$leg" in
        test-go)
            if [ -n "${STUB_STOP_LATE:-}" ]; then
                python3 "$STUB_STOP_LATE" launcher
            else
                (cd "$GATESTOP_FIXTURE_DIR" && GATESTOP_FIXTURE=launch "$STUB_ORPHAN_BIN" -test.run=^TestGateStopProcessFixture$)
            fi
            ;;
        image)
            for ((attempt=0; attempt<200; attempt++)); do
                [ ! -s "$GATESTOP_FIXTURE_DIR/ready" ] || break
                sleep 0.02
            done
            [ -s "$GATESTOP_FIXTURE_DIR/ready" ] || exit 2
            ;;
    esac
fi
if [ "${STUB_NESTED:-}" = "$leg" ]; then
    # Like test-go: a child in a process group of its own, stopped only by this script's trap,
    # and a trap that takes a moment (go test printing) before it gets there.
    set -m
    nested=0
    finish() { trap - EXIT; trap '' TERM INT HUP; sleep 1; [ "$nested" -gt 0 ] && kill -- "-$nested" 2>/dev/null; wait 2>/dev/null; }
    trap finish EXIT
    trap 'exit 143' TERM INT HUP
    sleep 30 &
    nested=$!
    echo $nested >> "$STUB_LOG.children"
    wait "$nested"
fi
[ -z "${STUB_SLOW:-}" ] || sleep "$STUB_SLOW"
for name in ${STUB_HANG:-}; do
    if [ "$name" = "$leg" ]; then
        sleep 30 &
        echo $! >> "$STUB_LOG.children"
        wait
    fi
done
for name in ${STUB_FAIL:-}; do
    if [ "$name" = "$leg" ]; then echo "STUB-FAIL $leg"; exit "${STUB_FAIL_EXIT:-1}"; fi
done
echo "STUB-DONE $leg"
exit 0
`
