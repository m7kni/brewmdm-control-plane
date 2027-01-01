package gaterecipe

import (
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

func TestDocsUseCurrentDevicesNavigation(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("git", "ls-files", "-z", "--", "AGENTS.md", "docs", ":(exclude)docs/history/**") // #nosec G204 -- fixed command and paths.
	cmd.Dir = repoRoot
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	// Match paths split across Markdown lines or emphasised a step at a time.
	plain := strings.NewReplacer("**", "", "`", "", "→", ">", ", then ", " > ")
	moved := regexp.MustCompile(`\b(Devices *> *(Enrolments?|Add a device|MDM-only enrolments|Automated|Move from another MDM|Pre-authorisations)|Library *> *(Signed packages|Apps|Brewfiles))\b`)
	repo := os.DirFS(repoRoot)
	for _, file := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		data, err := fs.ReadFile(repo, file)
		if err != nil {
			t.Fatal(err)
		}
		text := plain.Replace(strings.Join(strings.Fields(string(data)), " "))
		for _, old := range moved.FindAllString(text, -1) {
			t.Errorf("%s: outdated console path %q, check Enrolment or Software", file, old)
		}
	}
}
