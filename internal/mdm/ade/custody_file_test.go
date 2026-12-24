package ade

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCustodyImportPrivateFileRefusals(t *testing.T) {
	t.Parallel()
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "token")
	if err := os.WriteFile(path, []byte("synthetic-token"), 0600); err != nil {
		t.Fatal(err)
	}
	raw, err := ReadImportTokenFile(path)
	if err != nil || string(raw) != "synthetic-token" {
		t.Fatal("valid private file refused")
	}
	clear(raw)
	leaf := filepath.Join(directory, "leaf-link")
	parent := filepath.Join(directory, "parent-link")
	if err := os.Symlink(path, leaf); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(directory, parent); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(directory, "fifo")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{leaf, filepath.Join(parent, "token"), "relative-token", directory + "/./token", directory, fifo} {
		raw, err := ReadImportTokenFile(input)
		clear(raw)
		if err == nil || strings.Contains(fmt.Sprint(err), input) {
			t.Fatal("unsafe file accepted or error disclosed path")
		}
	}
	for _, mode := range []os.FileMode{0640, 0604} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		} // #nosec G302 -- constructed refusal fixture.
		raw, err := ReadImportTokenFile(path)
		clear(raw)
		if err == nil {
			t.Fatal("group/world-readable file accepted")
		}
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{nil, bytes.Repeat([]byte{'x'}, 65537)} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := ReadImportTokenFile(path)
		clear(raw)
		if err == nil {
			t.Fatal("empty/oversize file accepted")
		}
	}
}

// Actual distinct UIDs create and read a synthetic file; no fabricated Stat_t,
// permission skip, sudo grant or real token/key is involved. The same bounded
// Docker dependency used by the PostgreSQL integration tests is required.
func TestCustodyImportWrongOwnerRealUIDs(t *testing.T) {
	t.Parallel()
	if os.Getenv("BREWMDM_ADE_OWNER_WITNESS") == "1" {
		path := "/witness/token"
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int64(stat.Uid) != 65534 || os.Geteuid() != 0 || info.Mode().Perm() != 0600 {
			t.Fatal("fixture did not establish real owner 65534 and reader 0")
		}
		// Root can read this file through the kernel: refusal must be the actual
		// ownership check, not an ordinary EACCES accidentally masking its absence.
		ordinary, err := os.ReadFile(path)
		if err != nil || string(ordinary) != "synthetic-owner-fixture" {
			t.Fatal("wrong-owner fixture not otherwise readable")
		}
		clear(ordinary)
		raw, err := ReadImportTokenFile(path)
		clear(raw)
		if err == nil {
			t.Fatal("actual wrong-owner private file accepted")
		}
		return
	}
	directory, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	// The package watchdog covers the cold Linux cross-build. Start the
	// witness budget only when the executable is ready to stream.
	binary := filepath.Join(directory, "ade-owner.test")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-tags=http2legacy", "-o", binary, ".") // #nosec G204 -- fixed bounded test build, constructed temporary output.
	build.Env = append(os.Environ(), "GOOS=linux", "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("two-UID witness build failed: %v (%s)", err, output)
	}
	executable, err := os.Open(binary) // #nosec G304 -- constructed temporary test executable, not a credential or caller-supplied path.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = executable.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	// Stream the executable so a separate Docker daemon needs no runner-local path.
	command := exec.CommandContext(ctx, "docker", "run", "--rm", "--interactive", "--network", "none", "--user", "0:0", testdb.PostgresImage, "sh", "-ec", "mkdir /witness; cat > /witness/ade-owner.test; chmod 700 /witness/ade-owner.test; printf synthetic-owner-fixture > /witness/token; chown 65534:65534 /witness/token; chmod 600 /witness/token; BREWMDM_ADE_OWNER_WITNESS=1 exec /witness/ade-owner.test -test.run=^TestCustodyImportWrongOwnerRealUIDs$ -test.timeout=10s") // #nosec G204 -- fixed bounded no-egress synthetic witness; stdin carries only the built test executable.
	command.Stdin = executable
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("actual two-UID ownership witness failed: %v (%s)", err, output)
	}
}
