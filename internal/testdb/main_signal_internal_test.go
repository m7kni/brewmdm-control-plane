package testdb

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

// brokenPipeContainer stands in only for the runtime's container. Like a
// logging terminator, it writes to stderr before it finishes cleanup.
type brokenPipeContainer struct {
	testcontainers.Container
}

func (brokenPipeContainer) Terminate(context.Context, ...testcontainers.TerminateOption) error {
	_, err := fmt.Fprintln(os.Stderr, "synthetic termination log")
	if err == nil {
		return errors.New("write to closed stderr succeeded; want EPIPE")
	}
	if !errors.Is(err, syscall.EPIPE) {
		return fmt.Errorf("write to closed stderr: %w; want EPIPE", err)
	}
	_, err = fmt.Fprintln(os.Stdout, "cleanup finished")
	return err
}

// TestMainCleansUpAfterStderrCloses exercises the real TestMain signal handler
// in a child test binary. It requires no database or container runtime.
func TestMainCleansUpAfterStderrCloses(t *testing.T) {
	const child = "BREWMDM_TESTDB_CLOSED_STDERR_CHILD"
	if os.Getenv(child) == "1" {
		liveContainer.Store(&postgres.PostgresContainer{Container: brokenPipeContainer{}})
		if _, err := fmt.Fprintln(os.Stdout, "ready"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Second)
		t.Fatal("child was not stopped by TestMain")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestMainCleansUpAfterStderrCloses$") // #nosec G204 -- rerun only this test in the current test binary.
	cmd.Env = append(os.Environ(), child+"=1")
	cmd.Dir = t.TempDir()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stdout.Close() }()
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stderrReader.Close() }()
	defer func() { _ = stderrWriter.Close() }()
	cmd.Stderr = stderrWriter
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	if err := stderrWriter.Close(); err != nil {
		t.Fatal(err)
	}
	output := bufio.NewReader(stdout)
	if ready, err := output.ReadString('\n'); ready != "ready\n" || err != nil {
		t.Fatalf("child did not reach the cleanup test: first line %q, error %v (deadline: %v)", ready, err, ctx.Err())
	}
	if err := stderrReader.Close(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	remaining, readErr := io.ReadAll(output)
	waitErr := cmd.Wait()
	if readErr != nil || ctx.Err() != nil {
		t.Fatalf("read child output: %v (deadline: %v), wait: %v", readErr, ctx.Err(), waitErr)
	}
	var exit *exec.ExitError
	if !errors.As(waitErr, &exit) || exit.ExitCode() != 128+int(syscall.SIGTERM) || string(remaining) != "cleanup finished\n" {
		t.Fatalf("child cleanup after closed stderr: output %q, wait %v; want cleanup finished and exit 143", remaining, waitErr)
	}
}
