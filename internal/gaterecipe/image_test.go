package gaterecipe

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the real recipe from a linked worktree, with real Git objects and a
// Docker stub that reads the context handed to the build.
func TestImagePinnedProtocolCheckout(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bins, scratch := filepath.Join(root, "bin"), filepath.Join(root, "scratch")
	primary := filepath.Join(root, "control-plane")
	protocol := filepath.Join(root, "brewmdm-protocol")
	worktrees := filepath.Join(root, "worktrees")
	merged := filepath.Join(worktrees, "merged candidate")
	for _, dir := range []string{bins, scratch, primary, protocol, worktrees} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fixtures, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixtures.Close() })
	write := func(path string, data []byte, mode os.FileMode) {
		t.Helper()
		name, err := filepath.Rel(root, path)
		if err != nil {
			t.Fatal(err)
		}
		file, err := fixtures.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.Write(data)
		if err := errors.Join(writeErr, file.Chmod(mode), file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	env := append(recipeEnv("GIT_", "TMPDIR=", "BREWMDM_BUILD_CA_BUNDLE="),
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "TMPDIR="+scratch,
		"PATH="+bins+string(os.PathListSeparator)+os.Getenv("PATH"))
	git := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, "git", args...) // #nosec G204 -- arguments address only synthetic repos and files.
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(dir string) {
		t.Helper()
		git(dir, "add", ".")
		git(dir, "-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-qm", "fixture")
	}
	git(protocol, "init", "-q", "-b", "main")
	vectors := filepath.Join(protocol, "vectors")
	if err := os.Mkdir(vectors, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(vectors, "identity")
	write(marker, []byte("pinned content\n"), 0o600)
	commit(protocol)
	full := git(protocol, "rev-parse", "HEAD")
	pin := full[:12]
	write(marker, []byte("newer content\n"), 0o600)
	commit(protocol)
	newer := git(protocol, "rev-parse", "HEAD")
	git(protocol, "branch", pin) // A ref named like the pin must not override the object ID.
	write(marker, []byte("dirty content\n"), 0o600)

	const module = "github.com/m7kni/brewmdm-protocol/go"
	version := "v0.0.0-20000101000000-" + pin
	justfile, err := os.ReadFile(filepath.Join(repoRoot, "justfile")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	git(primary, "init", "-q", "-b", "main")
	write(filepath.Join(primary, "justfile"), justfile, 0o600)
	write(filepath.Join(primary, "go.mod"), []byte("module example.invalid/fixture\n\nrequire (\n\t"+module+" "+version+"\n)\n"), 0o600)
	commit(primary)
	git(primary, "worktree", "add", "--detach", merged, "HEAD")
	// Keep the old recipe's Go lookup offline when running this check on the base.
	write(filepath.Join(bins, "go"), []byte("#!/bin/sh\n[ \"$*\" = 'list -m "+module+"' ] || exit 99\nprintf '%s\\n' '"+module+" "+version+"'\n"), 0o500)
	write(filepath.Join(bins, "docker"), []byte(`#!/bin/sh
set -eu
printf '%s\n' 'Docker called'
for arg do
    case "$arg" in
        protocol=*)
            context=${arg#protocol=}
            printf 'Context: %s\n' "$context"
            cat "$context/vectors/identity"
            exit 0 ;;
    esac
done
exit 99
`), 0o500)

	run := func(t *testing.T) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(ctx, "just", "image") // #nosec G204 -- fixed recipe.
		cmd.Dir, cmd.Env = merged, env
		out, err := cmd.CombinedOutput()
		if files, readErr := os.ReadDir(scratch); readErr != nil || len(files) != 0 {
			t.Fatalf("image left scratch files %v (read error: %v)\n%s", files, readErr, out)
		}
		return string(out), err
	}
	builtPinned := func(t *testing.T, out string, err error) {
		t.Helper()
		if err != nil || !strings.Contains(out, "Context: "+scratch+string(filepath.Separator)) || !strings.HasSuffix(out, "pinned content\n") {
			t.Fatalf("expected the pinned archive in build scratch, got %v\n%s", err, out)
		}
	}
	refused := func(t *testing.T, out string, err error, messages ...string) {
		t.Helper()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || strings.Contains(out, "Docker called") {
			t.Fatalf("expected refusal before Docker, got %v\n%s", err, out)
		}
		for _, message := range messages {
			if !strings.Contains(out, message) {
				t.Errorf("refusal does not mention %q:\n%s", message, out)
			}
		}
	}

	t.Run("linked worktree", func(t *testing.T) {
		out, err := run(t)
		builtPinned(t, out, err)
		if !strings.Contains(out, protocol) || !strings.Contains(out, pin) {
			t.Errorf("image did not report the checkout and pin:\n%s", out)
		}
		dirty, err := os.ReadFile(marker) // #nosec G304 -- synthetic checkout in the test temp directory.
		if err != nil || string(dirty) != "dirty content\n" || git(protocol, "rev-parse", "HEAD") != newer {
			t.Fatalf("image modified the source checkout: %q (%v)", dirty, err)
		}
	})
	decoy := filepath.Join(worktrees, "brewmdm-protocol")
	if err := os.Mkdir(decoy, 0o700); err != nil {
		t.Fatal(err)
	}
	git(decoy, "init", "-q", "-b", "main")
	t.Run("skip checkout without the pin", func(t *testing.T) {
		out, err := run(t)
		builtPinned(t, out, err)
	})

	localSibling := filepath.Join(worktrees, "protocol")
	if err := os.Rename(decoy, decoy+"-hidden"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(protocol, localSibling); err != nil {
		t.Fatal(err)
	}
	t.Run("protocol sibling of the worktree", func(t *testing.T) {
		out, err := run(t)
		builtPinned(t, out, err)
	})
	if err := os.Rename(protocol, protocol+"-hidden"); err != nil {
		t.Fatal(err)
	}
	t.Run("refuses when no checkout holds the pin", func(t *testing.T) {
		out, err := run(t)
		refused(t, out, err, "no protocol checkout", pin, "../brewmdm-protocol", "../protocol", protocol)
	})
}
