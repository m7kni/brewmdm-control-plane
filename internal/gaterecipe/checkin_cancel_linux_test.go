package gaterecipe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

var cancelShards = []string{"Alpha", "Beta", "Gamma"}

// Exercise the real recipe and Linux supervisor, substituting only the go command
// and synthetic shard lists. Readiness means both processes can already receive a
// signal. Neither the worker nor the harness stops the descendant on the pass path.
func TestCheckinCancellationProgress(t *testing.T) {
	for _, tc := range []struct {
		name  string
		burst int
	}{
		{"single_term", 1},
		{"every_shard_term_burst", 50},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, shard := range cancelShards {
				write(t, filepath.Join(dir, shard+".txt"), "Test"+shard+"\n")
			}
			if err := os.WriteFile(filepath.Join(dir, "go"), []byte(checkinCancelStub), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
				t.Fatal(err)
			}
			output := runCheckinCancellation(t, dir, tc.burst)
			for _, shard := range cancelShards {
				requests := 0
				if shard == "Alpha" || tc.burst > 1 {
					requests = tc.burst
				}
				for event, want := range map[string]string{
					"requests": strconv.Itoa(requests), "worker-signal": "SIGINT", "child-signal": "SIGINT", "reaped": "0",
				} {
					if got := cancelReceipt(dir, shard, event); got != want {
						t.Errorf("%s %s = %q, want %q", shard, event, got, want)
					}
				}
				for _, line := range []string{
					"=== checkin " + shard + " (exit cancelled) ===",
					"STUB-CHECKIN " + shard,
					"STUB-CHECKIN-CLEANUP " + shard,
				} {
					if got := strings.Count("\n"+output, "\n"+line+"\n"); got != 1 {
						t.Errorf("%q appears %d times, want once\n%s", line, got, output)
					}
				}
			}
			t.Logf("launcher reaped with exit 143 and output reached EOF\n%s", checkinCancelSnapshot(dir))
		})
	}
}

// Wait for the launcher and output EOF separately. An exit status alone cannot
// establish that every writer closed, and a timeout must not count as cancellation.
func runCheckinCancellation(t *testing.T, dir string, burst int) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), recipeBound)
	defer cancel()
	cmd := exec.CommandContext(ctx, "just", "--no-deps", "--set", "checkin_shard_dir", dir, "test-go") // #nosec G204 -- fixed command and a test temp directory.
	cmd.Cancel = func() error {
		// Use only the kernel handle for the launcher Start created. Do not
		// let CommandContext fall back to sending KILL to a numeric PID.
		var signalErr error
		if err := cmd.Process.WithHandle(func(fd uintptr) {
			signalErr = unix.PidfdSendSignal(int(fd), unix.SIGKILL, nil, 0) // #nosec G115 -- a Linux pidfd is a file descriptor.
		}); err != nil {
			return err
		}
		if errors.Is(signalErr, unix.ESRCH) {
			return os.ErrProcessDone
		}
		return signalErr
	}
	cmd.Dir = repoRoot
	cmd.Env = append(recipeEnv("PATH=", "STUB_", "TMPDIR=", "BREWMDM_GATE_STOP_FD=", "GATE_GO_PACKAGES_FILE="),
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "TMPDIR="+dir,
		"STUB_CANCEL_DIR="+dir, "STUB_CANCEL_BURST="+strconv.Itoa(burst), "STUB_CANCEL_OWNER="+strconv.Itoa(os.Getpid()),
		"STUB_CHILD_LIFETIME="+strconv.Itoa(int(descendantLifetime/time.Second)))
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	cmd.Stdout, cmd.Stderr = w, w
	startErr := cmd.Start()
	_ = w.Close()
	if startErr != nil {
		t.Fatal(startErr)
	}
	launcherDone := make(chan struct{})
	waitResult := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		close(launcherDone)
		waitResult <- err
	}()
	t.Cleanup(func() {
		// Emergency release only after the verdict. Each fixture also has its
		// own lifetime bound; neither cleanup path can satisfy a signal receipt.
		write(t, filepath.Join(dir, "abort"), "abort")
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-launcherDone:
				if !slices.ContainsFunc(cancelShards, func(shard string) bool {
					return cancelReceipt(dir, shard, "child-ready") != "" && cancelReceipt(dir, shard, "reaped") == ""
				}) {
					return
				}
			default:
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("cancellation fixture still waiting for launcher or descendant reap after abort")
	})
	waited := waitResult
	// Publish the launcher from our own exec handle, not from a worker's journal.
	tmpLauncher := filepath.Join(dir, "launcher.tmp")
	write(t, tmpLauncher, strconv.Itoa(cmd.Process.Pid))
	if err := os.Rename(tmpLauncher, filepath.Join(dir, "launcher")); err != nil {
		t.Fatal(err)
	}
	type capture struct {
		output []byte
		err    error
	}
	pipe := make(chan capture, 1)
	go func() {
		const maxOutput = 8 << 10 // Three synthetic shards, not a dump of runner state.
		out, err := io.ReadAll(io.LimitReader(r, maxOutput+1))
		if len(out) > maxOutput {
			err = errors.New("fixture output exceeded capture limit")
		}
		pipe <- capture{out, err}
	}()
	var reapErr error
	var result capture
	var drainBound <-chan time.Time
	for waited != nil || pipe != nil {
		select {
		case reapErr = <-waited:
			waited = nil
			drainBound = time.After(time.Second) // The existing lifecycle recipe's output wait allowance.
		case result = <-pipe:
			pipe = nil
		case <-ctx.Done():
			t.Fatalf("recipe exceeded process bound: %v; launcher reaped=%t, pipe EOF=%t\n%s", ctx.Err(), waited == nil, pipe == nil && result.err == nil, checkinCancelSnapshot(dir))
		case <-drainBound:
			select {
			case result = <-pipe:
				pipe = nil
			default:
				t.Fatalf("launcher reaped but output pipe did not reach EOF: %v\n%s", reapErr, checkinCancelSnapshot(dir))
			}
		}
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("recipe exceeded process bound: %v\n%s", err, checkinCancelSnapshot(dir))
	}
	if result.err != nil {
		t.Fatalf("read recipe output: %v\n%s", result.err, checkinCancelSnapshot(dir))
	}
	var exit *exec.ExitError
	if !errors.As(reapErr, &exit) || exit.ExitCode() != 143 {
		t.Fatalf("recipe did not return cancellation status 143: %v\n%s\n%s", reapErr, checkinCancelSnapshot(dir), result.output)
	}
	return string(result.output)
}

func cancelReceipt(dir, shard, event string) string {
	path := filepath.Join(dir, shard+"."+event)
	raw, _ := os.ReadFile(path) // #nosec G304 -- fixed synthetic journal entries in a test temp directory.
	return string(raw)
}

func checkinCancelSnapshot(dir string) string {
	var summary strings.Builder
	for _, shard := range cancelShards {
		fmt.Fprintf(&summary, "checkin cancellation %s:", shard)
		for _, event := range []string{"worker-ready", "child-ready", "term-attempt", "first-term", "worker-signal", "requests", "child-signal", "reaped"} {
			fmt.Fprintf(&summary, " %s=%q", event, cancelReceipt(dir, shard, event))
		}
		fmt.Fprintln(&summary)
	}
	return summary.String()
}

// This Linux fixture synchronously receives blocked signals instead of depending
// on when a Bash trap runs. It sends TERM through a pidfd for its verified direct
// parent. The child's receipt is independent: only the supervisor can supply INT.
const checkinCancelStub = `#!/usr/bin/env python3
import os
import select
import signal
import sys
import time
from pathlib import Path

if sys.argv[1] == "list":
    print("github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin")
    sys.exit(0)
if sys.argv[1:3] != ["test", "./internal/mdm/checkin"]:
    sys.exit("unexpected fixture go command")
shard = {"^(TestAlpha)$": "Alpha", "^(TestBeta)$": "Beta", "^(TestGamma)$": "Gamma"}[sys.argv[-1]]
root = Path(os.environ["STUB_CANCEL_DIR"])
burst = int(os.environ["STUB_CANCEL_BURST"])
deadline = time.monotonic() + int(os.environ["STUB_CHILD_LIFETIME"])
signals = {signal.SIGINT, signal.SIGTERM, signal.SIGHUP}
signal.pthread_sigmask(signal.SIG_BLOCK, signals)
for sig in signals:
    signal.signal(sig, signal.SIG_DFL)


def record(name, value):
    path = root / (shard + "." + name)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(str(value))
    temp.replace(path)


def active():
    return time.monotonic() < deadline and not (root / "abort").exists()


def receive():
    while active():
        info = signal.sigtimedwait(signals, 0.02)
        if info is not None:
            return signal.Signals(info.si_signo).name
    return "no-signal"


def parent(pid):
    return int(Path(f"/proc/{pid}/stat").read_bytes().rpartition(b") ")[2].split()[1])


launcher_file = root / "launcher"
while active() and not launcher_file.exists():
    time.sleep(0.01)
launcher = int(launcher_file.read_text())
shell = os.getppid()
fd = os.pidfd_open(shell)
# Verify the direct parent is the recipe Bash under the launcher we started,
# not a subreaper that adopted us after an early recipe failure. Check liveness
# through the pidfd after reading parentage so a reused PID cannot pass the check.
launch_fd = os.pidfd_open(launcher)
try:
    supervisor = parent(shell)
    if (
        os.getppid() != shell
        or Path(f"/proc/{shell}/comm").read_text().strip() != "bash"
        or (supervisor != launcher and parent(supervisor) != launcher)
        or parent(launcher) != int(os.environ["STUB_CANCEL_OWNER"])
        or select.select([fd, launch_fd], [], [], 0)[0]
    ):
        sys.exit("unverified fixture recipe parent")
finally:
    os.close(launch_fd)
child = os.fork()
if child == 0:
    os.close(fd)
    record("child-ready", os.getpid())
    receipt = receive()
    record("child-signal", receipt)
    os._exit(0 if receipt == "SIGINT" else 2)

try:
    print("STUB-CHECKIN " + shard, flush=True)
    record("worker-ready", str(os.getpid()) + "/" + str(shell))
    ready = [(root / (s + "." + role)) for s in ("Alpha", "Beta", "Gamma") for role in ("worker-ready", "child-ready")]
    while active() and not all(p.exists() for p in ready):
        time.sleep(0.01)
    if active():
        sends = burst if shard == "Alpha" or burst > 1 else 0
        if sends:
            record("term-attempt", 1)
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            record("first-term", "accepted")
        receipt = receive()
        record("worker-signal", receipt)
        # The first INT proves cleanup is underway. Keep this worker alive
        # while sending the remaining TERM requests so they overlap cleanup.
        if receipt == "SIGINT":
            for _ in range(1, sends):
                signal.pidfd_send_signal(fd, signal.SIGTERM)
            record("requests", sends)
            print("STUB-CHECKIN-CLEANUP " + shard, flush=True)
finally:
    os.close(fd)
    _, status = os.waitpid(child, 0)
    record("reaped", os.waitstatus_to_exitcode(status))
`
