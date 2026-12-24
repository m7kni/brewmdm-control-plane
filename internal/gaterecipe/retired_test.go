package gaterecipe

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The remote gate runner was retired on 2026-11-28 (owner decision): a candidate is gated by hosted
// CI's ci-success on its pull request, and the slow tier (the full Go race suite, the repository
// readers and every browser project) runs in nightly-full.yml. No tracked file may call, configure
// or branch on that runner again. Historical records keep their wording.
func TestRetiredRemoteRunnerStaysRetired(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat(filepath.Join(repoRoot, ".gaterunner.yaml")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf(".gaterunner.yaml is still in the tree (stat: %v): the remote gate contract is retired", err)
	}
	cmd := exec.Command("git", "ls-files", "-z") // #nosec G204 -- fixed command.
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	historical := []string{"docs/history/", ".github/tracker/history/"}
	exempt := map[string]string{
		"internal/gaterecipe/retired_test.go": "this guard names what it forbids",
	}
	// Old worktrees can still hold the runner's untracked staging directory, which carries copies of
	// another repository. Each ignore file must keep its one line for it, and that line is the only
	// mention it may make.
	ignoreLines := map[string]string{".gitignore": ".gaterun/", ".dockerignore": ".gaterun"}
	// Lowercase markers match case-insensitively; the environment names match exactly.
	markers := []string{"gaterun", "gate-runner", "gate-materialise", "gate-remote", "_gate-protocol", "_gate-submit", "_gate-change-scope"}
	envNames := []string{"GATERUN_", "GR_RUN_ID", "GR_SLOT", "BREWMDM_GATE_GOMODCACHE", "GATE_CHANGE_SCOPE_DIR"}
files:
	for _, path := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		for _, prefix := range historical {
			if strings.HasPrefix(path, prefix) {
				continue files
			}
		}
		if strings.HasPrefix(path, ".gaterun/") {
			t.Errorf("%s is tracked: the remote gate staging directory holds copies of another repository and must never be committed", path)
			continue
		}
		if _, ok := exempt[path]; ok {
			continue
		}
		info, err := os.Lstat(filepath.Join(repoRoot, path))
		if errors.Is(err, fs.ErrNotExist) || (err == nil && !info.Mode().IsRegular()) {
			continue // deleted in the worktree but not yet staged, or a symlink or submodule
		}
		if err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(filepath.Join(repoRoot, path)) // #nosec G304 -- a tracked repository path.
		if err != nil {
			t.Fatal(err)
		}
		if bytes.IndexByte(data, 0) >= 0 {
			continue // binary
		}
		text := string(data)
		if line, ok := ignoreLines[path]; ok {
			lines := strings.Split(text, "\n")
			kept := lines[:0]
			for _, l := range lines {
				if strings.TrimSpace(l) != line {
					kept = append(kept, l)
				}
			}
			if len(kept) == len(lines) {
				t.Errorf("%s no longer ignores %s: old worktrees still hold it", path, line)
			}
			text = strings.Join(kept, "\n")
			delete(ignoreLines, path)
		}
		lower := strings.ToLower(text)
		for _, marker := range markers {
			if strings.Contains(lower, marker) {
				t.Errorf("%s still mentions %q: the remote gate runner is retired", path, marker)
			}
		}
		for _, name := range envNames {
			if strings.Contains(text, name) {
				t.Errorf("%s still reads %s, which only the retired remote gate runner set", path, name)
			}
		}
	}
	for path, line := range ignoreLines {
		t.Errorf("%s is not tracked, so nothing ignores %s", path, line)
	}
}
