package gaterecipe

import (
	"errors"
	"os/exec"
	"testing"
)

func TestDocsUseCurrentDevicesNavigation(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("git", "grep", "-nF", "-e", "Devices > Enrolment", "-e", "Devices, then Enrolment", "--", "AGENTS.md", "docs", ":(exclude)docs/history/**") // #nosec G204 -- fixed command and paths.
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		t.Errorf("use the current Devices tabs instead of the removed Enrolment tab:\n%s", out)
	case !errors.As(err, &exit) || exit.ExitCode() != 1:
		t.Fatalf("search documentation: %v\n%s", err, out)
	}
}
