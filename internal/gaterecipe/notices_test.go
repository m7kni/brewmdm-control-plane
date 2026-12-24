package gaterecipe

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The licences of what the image ships require their text to travel with it: the image carries the
// notices, and both halves are checked for drift in hosted CI.
func TestThirdPartyNoticesShipAndAreChecked(t *testing.T) {
	t.Parallel()
	for path, wants := range map[string][]string{
		"Dockerfile": {
			"\nCOPY LICENSE /usr/share/doc/brewmdm/LICENSE\n",
			"\nCOPY web/third-party/ /usr/share/doc/brewmdm/third-party/\n",
		},
		".github/workflows/ci.yml": {
			"run: just notices-check-go </dev/null\n",
			"run: just notices-check-npm </dev/null\n",
		},
	} {
		contents, err := os.ReadFile(filepath.Join(repoRoot, path)) // #nosec G304 -- fixed repository files.
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(contents), want) {
				t.Errorf("%s lacks %q", path, strings.TrimSpace(want))
			}
		}
	}
}

// A package without its own licence text ships no notice, so generation refuses it unless this
// repository holds a reviewed text for it. A licence for something inside it, such as a font,
// does not stand in.
func TestThirdPartyNoticesRefuseAPackageWithoutItsLicenceText(t *testing.T) {
	t.Parallel()
	const script = `
import pathlib, sys
sys.path.insert(0, "tools/notices")
import notices
notices.npm_packages = lambda: [(sys.argv[1], "MIT", pathlib.Path(sys.argv[2]))]
print(notices.npm_notices())
`
	bare, fontOnly := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(fontOnly, "fonts"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fontOnly, "fonts", "font-LICENCE.txt"), []byte("font terms\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	generate := func(name, directory string) (string, error) {
		cmd := exec.CommandContext(t.Context(), "python3", "-B", "-c", script, name, directory) // #nosec G204 -- fixed script, test paths.
		cmd.Dir = repoRoot
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	for _, name := range []string{"@m7kni/unreviewed", "unreviewed"} {
		for _, directory := range []string{bare, fontOnly} {
			if out, err := generate(name, directory); err == nil || !strings.Contains(out, "no licence text") {
				t.Errorf("%s was not refused for lacking a licence text: %v\n%s", name, err, out)
			}
		}
	}
	for _, directory := range []string{bare, fontOnly} {
		out, err := generate("@m7kni/tokens", directory)
		if err != nil || !strings.Contains(out, "Permission is hereby granted") {
			t.Errorf("the reviewed text was not used: %v\n%s", err, out)
		}
	}
}

// The publisher holds a write token, so it takes exactly the two notices files and only onto a
// Renovate branch.
func TestNoticesPublisherCommitsOnlyTheNoticesToARenovateBranch(t *testing.T) {
	t.Parallel()
	publish := func(branch, directory string) (string, error) {
		command := exec.Command("python3", "-B", "tools/notices/publish.py", "--dry-run",
			"--repository", "owner/name", "--head", "abc", "--branch", branch, "--directory", directory) // #nosec G204 -- fixed script.
		command.Dir = repoRoot
		output, err := command.CombinedOutput()
		return string(output), err
	}
	write := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("notice\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good := t.TempDir()
	write(filepath.Join(good, "go-notices.txt"))
	write(filepath.Join(good, "npm-notices.txt"))
	output, err := publish("renovate/aws", good)
	if err != nil || !strings.Contains(output, `"path": "web/third-party/go-notices.txt"`) ||
		!strings.Contains(output, `"expectedHeadOid": "abc"`) {
		t.Fatalf("publish refused the notices: %v\n%s", err, output)
	}
	if output, err := publish("feature/aws", good); err == nil {
		t.Errorf("publish accepted a branch Renovate does not own:\n%s", output)
	}
	extra := t.TempDir()
	for _, name := range []string{"go-notices.txt", "npm-notices.txt", "justfile"} {
		write(filepath.Join(extra, name))
	}
	if output, err := publish("renovate/aws", extra); err == nil {
		t.Errorf("publish accepted a third file:\n%s", output)
	}
	linked := t.TempDir()
	write(filepath.Join(linked, "go-notices.txt"))
	if err := os.Symlink(filepath.Join(good, "npm-notices.txt"), filepath.Join(linked, "npm-notices.txt")); err != nil {
		t.Fatal(err)
	}
	if output, err := publish("renovate/aws", linked); err == nil {
		t.Errorf("publish accepted a symbolic link:\n%s", output)
	}
}

// Code from the pull request and a write token never share a job.
func TestNoticesWorkflowKeepsTheTokenFromTheBranchCode(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	text := readYAML(t, ".github/workflows/renovate-notices.yml", &workflow)
	generate, commit, found := strings.Cut(string(text), "\n  commit:\n")
	if !found {
		t.Fatal("renovate-notices.yml has no commit job")
	}
	for _, refused := range []string{"id-token", "broker-token", "contents: write"} {
		if strings.Contains(generate, refused) {
			t.Errorf("the generating job holds %q", refused)
		}
	}
	for _, refused := range []string{"just ", "pnpm", "go-test-env"} {
		if strings.Contains(commit, refused) {
			t.Errorf("the committing job runs branch code: %q", refused)
		}
	}
	if !strings.Contains(commit, "ref: ${{ github.event.pull_request.base.sha }}") {
		t.Error("the committing job must run the publisher from the base branch")
	}
}
