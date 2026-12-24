package gaterecipe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrePushHook(t *testing.T) {
	t.Parallel()
	f := newFastFixture(t, smallWeights, true)
	recipe, err := os.ReadFile(filepath.Join(repoRoot, "justfile")) // #nosec G304 -- fixed repository file.
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, "justfile", string(recipe))
	hooks, err := filepath.Abs(filepath.Join(repoRoot, ".githooks"))
	if err != nil {
		t.Fatal(err)
	}
	f.git(t, "config", "core.hooksPath", hooks)
	const changed = "internal/landing/landing_test.go"
	f.put(t, changed, "package landing\n")
	f.put(t, "tools/profilemanifests/pin.json", "{}\n")
	f.git(t, "add", "--", changed, "tools/profilemanifests/pin.json")
	f.git(t, "commit", "-qm", "test and catalogue input")
	// Run the real hook recipes. Every pushed branch gets the same quick checks, never check-fast.
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	for name, body := range map[string]string{
		"just": `if [[ -n "${JUST_CALL_LOG:-}" ]]; then printf '%s\n' "$*" >> "$JUST_CALL_LOG"; fi
if [[ "$*" == check-fast ]]; then echo "the hook must not run check-fast" >&2; exit 1; fi
exec "$REAL_JUST" "$@"`,
		"go":            `echo "unexpected go $*"; exit 1`,
		"golangci-lint": `echo "lint $*"`,
		"python3":       `echo "generated $*"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o700); err != nil { // #nosec G306 -- executable stubs in a private temp directory.
			t.Fatal(err)
		}
	}
	baseEnv := func(env ...string) []string {
		out := append(recipeEnv("GIT_", "PATH=", "JUST_CALL_LOG="),
			"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
			"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "REAL_JUST="+realJust)
		return append(out, env...)
	}
	run := func() (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "git", "hook", "run", "pre-push")
		cmd.Dir = f.dir
		cmd.Env = baseEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	hookPath := filepath.Join(hooks, "pre-push")
	runHookWithStdin := func(stdin string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, hookPath) // #nosec G204 -- repository hook path in a test fixture.
		cmd.Dir = f.dir
		cmd.Stdin = strings.NewReader(stdin)
		cmd.Env = baseEnv()
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	runGitPush := func(env []string, args ...string) (string, error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		fullArgs := append([]string{"-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "gc.autoDetach=false", "push"}, args...)
		cmd := exec.CommandContext(ctx, "git", fullArgs...) // #nosec G204 -- fixed git binary with test fixture arguments.
		cmd.Dir = f.dir
		cmd.Env = baseEnv(env...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// The stubbed python3 answers the sweep and the catalogue check.
	ran := func(out string) bool {
		return strings.Contains(out, "generated .github/privacy/sweep") && strings.Contains(out, "check-loop-push: ")
	}
	if out, err := run(); err != nil || !ran(out) || !strings.Contains(out, "./internal/landing") ||
		!strings.Contains(out, "tools/profilemanifests/generate_catalogue.py --check") {
		t.Fatalf("expected the sweep, light lint and generated-file checks without go test: %v\n%s", err, out)
	}

	// Real git push boundary against a bare temp remote: delete-only skips just, while normal
	// update and mixed delete+update pushes still run the gate.
	remoteDir := t.TempDir()
	initRemote := exec.CommandContext(t.Context(), "git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", "-c", "gc.autoDetach=false", "init", "--bare", "-q", remoteDir) // #nosec G204 -- fixed git binary with temp directory path.
	initRemote.Env = append(recipeEnv("GIT_"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	if out, err := initRemote.CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, out)
	}
	f.git(t, "remote", "add", "bare", remoteDir)
	remoteHasRef := func(ref string) bool {
		t.Helper()
		check := exec.CommandContext(t.Context(), "git", "--git-dir", remoteDir, "show-ref", "--verify", "--quiet", ref) // #nosec G204 -- fixed git binary with test fixture arguments.
		check.Env = append(recipeEnv("GIT_"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
		return check.Run() == nil
	}

	pushLog := filepath.Join(t.TempDir(), "just-update.log")
	if out, err := runGitPush([]string{"JUST_CALL_LOG=" + pushLog}, "bare", "HEAD:refs/heads/delete-me"); err != nil || !ran(out) {
		t.Fatalf("normal branch push must still run the hook checks: %v\n%s", err, out)
	}
	if !remoteHasRef("refs/heads/delete-me") {
		t.Fatal("expected bare remote to contain refs/heads/delete-me after push")
	}
	deleteLog := filepath.Join(t.TempDir(), "just-delete.log")
	if out, err := runGitPush([]string{"JUST_CALL_LOG=" + deleteLog}, "bare", "--delete", "delete-me"); err != nil || ran(out) {
		t.Fatalf("delete-only push should exit 0 without running just: %v\n%s", err, out)
	}
	if _, err := os.Stat(deleteLog); !os.IsNotExist(err) {
		t.Fatalf("delete-only push invoked just (log exists: %v)", err)
	}
	if remoteHasRef("refs/heads/delete-me") {
		t.Fatal("expected refs/heads/delete-me to be deleted on bare remote")
	}

	if out, err := runGitPush(nil, "--no-verify", "bare", "HEAD:refs/heads/mixed-delete"); err != nil {
		t.Fatalf("seed bare remote refs: %v\n%s", err, out)
	}

	mixedLog := filepath.Join(t.TempDir(), "just-mixed.log")
	if out, err := runGitPush([]string{"JUST_CALL_LOG=" + mixedLog}, "bare", ":refs/heads/mixed-delete", "HEAD:refs/heads/mixed-update"); err != nil || !ran(out) {
		t.Fatalf("mixed delete+update push must still run the hook checks: %v\n%s", err, out)
	}
	if remoteHasRef("refs/heads/mixed-delete") || !remoteHasRef("refs/heads/mixed-update") {
		t.Fatal("mixed push did not apply both delete and update on bare remote")
	}

	// Direct hook invocation for arbitrary stdin edge cases (git hook run does not forward stdin).
	const (
		deleteOne  = "(delete) 0000000000000000000000000000000000000000 refs/heads/old 1111111111111111111111111111111111111111\n"
		deleteTwo  = "(delete) 0000000000000000000000000000000000000000 refs/heads/old-a 1111111111111111111111111111111111111111\n(delete) 0000000000000000000000000000000000000000 refs/heads/old-b 2222222222222222222222222222222222222222"
		updateLine = "refs/heads/feat 3333333333333333333333333333333333333333 refs/heads/feat 1111111111111111111111111111111111111111\n"
	)
	for _, tc := range []struct {
		name  string
		stdin string
	}{
		{name: "single delete", stdin: deleteOne},
		{name: "multiple deletes no trailing newline", stdin: deleteTwo},
	} {
		if out, err := runHookWithStdin(tc.stdin); err != nil || out != "" {
			t.Fatalf("delete-only stdin (%s) should exit 0 without running just: %v\n%s", tc.name, err, out)
		}
	}
	for _, tc := range []struct {
		name  string
		stdin string
	}{
		{name: "mixed delete and update", stdin: deleteOne + updateLine},
		{name: "malformed delete line", stdin: "(delete) 0000000000000000000000000000000000000000\n"},
		{name: "extra token delete line", stdin: "(delete) 0000000000000000000000000000000000000000 refs/heads/old 1111111111111111111111111111111111111111 extra\n"},
		{name: "blank line only", stdin: "\n"},
	} {
		if out, err := runHookWithStdin(tc.stdin); err != nil || !ran(out) {
			t.Fatalf("non-delete stdin (%s) must still run the hook checks: %v\n%s", tc.name, err, out)
		}
	}
	// The sweep is handed its base, so that a clone without a signed-in gh can push: a fork's
	// upstream first, then the remote being pushed to, then origin.
	for _, base := range []string{"refs/remotes/origin/main", "refs/remotes/bare/main", "refs/remotes/upstream/main"} {
		f.git(t, "update-ref", base, "refs/remotes/origin/main")
		stdin := exec.CommandContext(t.Context(), hookPath, "bare", remoteDir) // #nosec G204 -- repository hook path in a test fixture.
		stdin.Dir, stdin.Env, stdin.Stdin = f.dir, baseEnv(), strings.NewReader(updateLine)
		out, err := stdin.CombinedOutput()
		want := "generated .github/privacy/sweep --base " + base + " --head " + strings.Repeat("3", 40) + "\n"
		if err != nil || !strings.Contains(string(out), want) {
			t.Fatalf("expected the sweep to be given %s: %v\n%s", base, err, out)
		}
	}
	// Every pushed ref is swept, whatever is checked out; a deleted one publishes nothing.
	other := strings.Replace(updateLine, strings.Repeat("3", 40), strings.Repeat("4", 40), 1)
	out, err := runHookWithStdin(updateLine + deleteOne + other)
	if err != nil || strings.Count(out, "generated .github/privacy/sweep") != 2 ||
		!strings.Contains(out, "--head "+strings.Repeat("3", 40)) || !strings.Contains(out, "--head "+strings.Repeat("4", 40)) {
		t.Fatalf("expected one sweep for each pushed ref: %v\n%s", err, out)
	}
	if out, err := run(); err != nil || !strings.Contains(out, "--head HEAD\n") {
		t.Fatalf("a run with no pushed refs sweeps HEAD: %v\n%s", err, out)
	}
	f.put(t, changed, "package landing\n\nvar value=1\n")
	f.git(t, "commit", "-qm", "bad format", "--", changed)
	if out, err := run(); err == nil || !strings.Contains(out, changed) {
		t.Fatalf("unformatted Go file should block the push: %v\n%s", err, out)
	}
}

func TestCheckLoopPushGeneratorDriftHints(t *testing.T) {
	t.Parallel()
	recipe, err := os.ReadFile(filepath.Join(repoRoot, "justfile")) // #nosec G304 -- fixed repository file.
	if err != nil {
		t.Fatal(err)
	}
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		file     string
		body     string
		wantHint string
	}{
		{name: "schema", file: "tools/schemadigest/touch.txt", body: "x\n", wantHint: "go generate ./db/schema"},
		{name: "sqlc", file: "db/queries/sample.sql", body: "SELECT 1;\n", wantHint: "just gen-store"},
		{name: "queries", file: "internal/landing/landing.go", body: "package landing\n", wantHint: "just gen-store"},
		{name: "catalogue", file: "tools/profilemanifests/pin.json", body: "{}\n", wantHint: "just gen-profilemanifests"},
		{name: "fixture", file: "tools/ownerdevicefixture/touch.txt", body: "x\n", wantHint: "just gen-owner-device-fixture"},
		{name: "registry", file: "tools/availabilityindexgen/touch.txt", body: "x\n", wantHint: "just availability-index-refresh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFastFixture(t, smallWeights, false)
			f.put(t, "justfile", string(recipe))
			f.put(t, "db/schema/schema.sha256", "stale\n")
			f.put(t, "internal/dbquery/queries_generated.go", "package dbquery // stale\n")
			f.git(t, "add", "--", "justfile", "db/schema/schema.sha256", "internal/dbquery/queries_generated.go")
			f.git(t, "commit", "-qm", "base generated files")
			f.git(t, "update-ref", "refs/remotes/origin/main", "HEAD")

			f.put(t, tc.file, tc.body)
			f.git(t, "add", "--", tc.file)
			f.git(t, "commit", "-qm", "trigger "+tc.name)

			bin := t.TempDir()
			for name, body := range map[string]string{
				"golangci-lint": `exit 0`,
				"sqlc":          `echo "sqlc diff found drift" >&2; exit 1`,
				"python3":       `echo "catalogue drift" >&2; exit 1`,
				"go": `if [[ "${1:-}" == run ]]; then
  target="${2:-}"
  shift 2
  out=""
  while [[ $# -gt 0 ]]; do
    if [[ "$1" == -out ]]; then out="${2:-}"; shift 2; continue; fi
    shift
  done
  case "$target" in
    ./tools/schemadigest|./internal/dbquery/cmd/gen)
      printf 'fresh\n' > "$out"
      exit 0
      ;;
    ./tools/ownerdevicefixture|./tools/availabilityindexgen)
      echo "$target drift" >&2
      exit 1
      ;;
  esac
fi
echo "unexpected go $*" >&2
exit 1`,
			} {
				if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o700); err != nil { // #nosec G306 -- executable stubs in a private temp directory.
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, realJust, "check-loop-push") // #nosec G204 -- real just binary resolved from PATH.
			cmd.Dir = f.dir
			cmd.Env = append(recipeEnv("GIT_", "PATH="), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
				"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("expected check-loop-push to fail for %s, got success:\n%s", tc.name, out)
			}
			if !strings.Contains(string(out), tc.wantHint) {
				t.Fatalf("check-loop-push output for %s missing fix hint %q:\n%s", tc.name, tc.wantHint, out)
			}
		})
	}
}
