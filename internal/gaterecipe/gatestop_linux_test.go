package gaterecipe

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestCheckHeavyStopsReparentedLegChild(t *testing.T) {
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	first := filepath.Join(dir, "first")
	write(t, filepath.Join(dir, ".gate-stop-fixture"), "owned fixture directory")
	t.Cleanup(func() {
		// The fixture stops itself on this marker, including on a red run. Never
		// signal a numeric PID that has left the launcher's custody.
		write(t, filepath.Join(dir, "abort"), "abort")
		if _, err := os.Stat(ready); err == nil {
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
			t.Error("fixture did not acknowledge cleanup")
		}
	})
	result := runCheckHeavy(t, "STUB_ORPHAN_BIN="+bin, "GATESTOP_FIXTURE_DIR="+dir, "STUB_FAIL=image")
	if result.err == nil || !strings.Contains(result.output, "check: fail fast: image failed") {
		t.Fatalf("image did not trigger fail-fast: %v\n%s", result.err, result.output)
	}
	if raw, err := os.ReadFile(ready); err != nil || len(raw) == 0 { // #nosec G304 -- fixture temp file.
		t.Fatalf("no reparenting witness: %q, %v\n%s", raw, err, result.output)
	}
	if raw, err := os.ReadFile(first); err != nil || string(raw) != "interrupt" { // #nosec G304 -- fixture temp file.
		t.Fatalf("reparented child's first signal = %q (%v), want interrupt before recipe return\n%s", raw, err, result.output)
	}
}

func TestCheckHeavyLateGroupGetsINTBeforeHardStop(t *testing.T) {
	dir := t.TempDir()
	fixture, err := filepath.Abs("testdata/stoplate.py")
	if err != nil {
		t.Fatal(err)
	}
	outside := exec.Command("python3", fixture, "outside") // #nosec G204 -- this test's fixture path.
	outside.Env = append(recipeEnv("GATESTOP_FIXTURE_DIR="), "GATESTOP_FIXTURE_DIR="+dir)
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = outside.Process.Kill() // Direct, still unreaped fixture child only.
		_ = outside.Wait()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "outside.ready")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("outside fixture was not ready")
		}
		time.Sleep(20 * time.Millisecond)
	}
	began := time.Now()
	result := runCheckHeavy(t, "STUB_STOP_LATE="+fixture, "GATESTOP_FIXTURE_DIR="+dir, "STUB_FAIL=image")
	elapsed := time.Since(began)
	var exit *exec.ExitError
	if !errors.As(result.err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("recipe did not preserve image failure: %v\n%s", result.err, result.output)
	}
	marker := func(name string) string {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name)) // #nosec G304 -- fixture temp file.
		if err != nil {
			t.Fatalf("read %s: %v\n%s", name, err, result.output)
		}
		return string(raw)
	}
	if first := marker("parent.first"); first != "SIGINT" {
		t.Fatalf("parent's first signal = %s, want INT", first)
	}
	if initial, after := marker("parent.ready"), marker("parent.on-term"); initial == after {
		t.Fatalf("fixture parent was not reparented before TERM, PPID still %s", after)
	}
	grace, err := time.ParseDuration(marker("parent.grace") + "s")
	// The handler measures receipt, not the delivery syscalls. Allow for
	// scheduling the first observer; the supervisor clock uses full seconds.
	if err != nil || grace < 59*time.Second {
		t.Fatalf("measured INT-to-TERM interval = %v (%v)", grace, err)
	}
	if first := marker("late.first"); first != "SIGINT" {
		t.Fatalf("late group's first signal = %s, want INT", first)
	}
	if _, err := os.Stat(filepath.Join(dir, "late.term")); !os.IsNotExist(err) {
		t.Fatalf("late group got TERM without a full INT grace: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "late.timed-out")); !os.IsNotExist(err) {
		t.Fatalf("late group timed out itself instead of being stopped: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "outside.first")); !os.IsNotExist(err) {
		t.Fatalf("fixture outside the recipe tree was signalled: %v", err)
	}
	// The image verdict is polled at 5 s; then the stubborn group holds the
	// output pipe open until the original 90 s shutdown ceiling is reached.
	if elapsed < 90*time.Second || elapsed > 100*time.Second {
		t.Fatalf("recipe returned after %v, want the original hard stop", elapsed)
	}
	t.Logf("parent INT-to-TERM receipt interval %s; late group INT first, no TERM; recipe returned after %s", grace, elapsed)
}

func TestGoFailFastKeepsCleanupOutput(t *testing.T) {
	packages := filepath.Join(t.TempDir(), "packages")
	write(t, packages, "stub/main\n"+httpapiPkg+"\n"+checkinPkg+"\n")
	result := runGoRecipe(t, packages, []string{"test-go"},
		"STUB_FAIL=main", "STUB_FAIL_HANG=1", "STUB_CLEANUP_OUTPUT=main")
	var exit *exec.ExitError
	if !errors.As(result.err, &exit) || exit.ExitCode() != 1 || !strings.Contains(result.output, "test-go: fail fast: stub/main failed") {
		t.Fatalf("main failure did not stop the recipe: %v\n%s", result.err, result.output)
	}
	if !strings.Contains(result.output, "STUB-CLEANUP main INT") {
		t.Fatalf("missing main binary's INT cleanup output\n%s", result.output)
	}
	if phases := result.phases(t); len(phases) != 1 || phases["main"] != 1 {
		t.Errorf("fail-fast started unexpected phases: %v", phases)
	}
}

// The supervisor owns processes by the identity it observed at adoption. Exact
// reviews found these ways to lose that: a descendant reparented while the final
// 90 s scan ran escaped the KILL sweep; a process that forked after the sweep's
// /proc read and exited before adoption hid its child; a leader whose main
// thread had exited looked dead to /proc and hid its live tree; a final sweep
// that hit its pass cap still reported success; and a new descendant given the
// reaped recipe's PID was never signalled and had its exit credited as the
// recipe's status. A second failed adoption of a live process must also keep
// the sweep open. testdata/stoprace.py drives the real shutdown code over real
// processes and controls the interleavings through the supervisor's inputs.
// It refuses to run if GRACE or LIMIT changed. Its exit 2 means the race was
// never reached.
func TestGateStopOwnershipSurvivesReparentingAndPIDReuse(t *testing.T) {
	helper, err := filepath.Abs("gate-stop.py")
	if err != nil {
		t.Fatal(err)
	}
	driver, err := filepath.Abs("testdata/stoprace.py")
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{
		"final-scan-reparent", "final-sweep-exit-after-fork", "final-sweep-live-adoption-failure",
		"zombie-leader", "final-sweep-cap", "reused-pid-stopped", "reused-pid-not-credited",
	} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			// The reparenting race waits out the unchanged 90 s limit.
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, "python3", "-B", driver, scenario, helper) // #nosec G204 -- this test's fixture paths.
			cmd.Env = recipeEnv()
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			out, err := cmd.CombinedOutput()
			// The verdict is the driver's last line; the helper's own stderr
			// (the pass-cap warning, say) may come before it.
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			verdict := lines[len(lines)-1]
			if err != nil || !strings.HasPrefix(verdict, "pass: ") {
				t.Fatalf("%s: %v\n%s", scenario, err, out)
			}
			t.Log(strings.TrimSpace(string(out)))
		})
	}
}

func TestGateStopProcessFixture(t *testing.T) {
	role := os.Getenv("GATESTOP_FIXTURE")
	if role != "" {
		if _, err := os.Stat(".gate-stop-fixture"); err != nil {
			t.Fatal("fixture child must run in its temporary directory")
		}
	}
	switch role {
	case "launch":
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(bin, "-test.run=^TestGateStopProcessFixture$") // #nosec G204 -- re-exec this test binary.
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		cmd.Env = append(os.Environ(), "GATESTOP_FIXTURE=child", fmt.Sprintf("GATESTOP_ORIGINAL_PARENT=%d", os.Getpid()))
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Process.Release(); err != nil {
			t.Fatal(err)
		}
	case "child":
		defer write(t, "done", "done")
		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(signals)
		deadline := time.After(15 * time.Second)
		poll := time.NewTicker(20 * time.Millisecond)
		defer poll.Stop()
		ready := false
		for {
			select {
			case sig := <-signals:
				write(t, "first", sig.String())
				return
			case <-deadline:
				return
			case <-poll.C:
				if _, err := os.Stat("abort"); err == nil {
					return
				}
				if !ready && fmt.Sprint(os.Getppid()) != os.Getenv("GATESTOP_ORIGINAL_PARENT") {
					write(t, "ready", fmt.Sprint(os.Getppid()))
					ready = true
				}
			}
		}
	}
}
