package gaterecipe

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Run the actual recipes with quiet tools. On a cold cache, the last message
// before a tool starts can be the only indication of progress for a while.
func TestFirstRunAnnouncesSlowGoSteps(t *testing.T) {
	dir := t.TempDir()
	const stub = `#!/bin/sh
case "$1" in
  env) exit 0 ;;
  --version) echo 'golangci-lint has version 0.0.0'; exit 0 ;;
esac
echo "started ${0##*/} $*"
`
	for _, tool := range []string{"go", "golangci-lint", "uv", "git"} {
		if err := os.WriteFile(filepath.Join(dir, tool), []byte(stub), 0o700); err != nil { // #nosec G306 -- executable test tools in a private directory.
			t.Fatal(err)
		}
	}
	arbitreVerOut, err := exec.CommandContext(t.Context(), "just", "--justfile", filepath.Join(repoRoot, "justfile"), "--evaluate", "arbitre_version").Output() // #nosec G204 -- fixed recipe path and variable name.
	if err != nil {
		t.Fatalf("evaluate arbitre_version: %v", err)
	}
	arbitreStub := "#!/bin/sh\necho '" + strings.TrimSpace(string(arbitreVerOut)) + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "arbitre"), []byte(arbitreStub), 0o700); err != nil { // #nosec G306 -- executable test tools in a private directory.
		t.Fatal(err)
	}
	for _, tc := range []struct {
		recipe string
		steps  []string
	}{
		{"setup", []string{"Building golangci-lint", "started go install github.com/golangci", "Building sqlc", "started go install github.com/sqlc-dev"}},
		{"lint-go", []string{"Running go vet", "started go vet", "Running golangci-lint", "started golangci-lint run"}},
	} {
		t.Run(tc.recipe, func(t *testing.T) {
			args := []string{"--justfile", filepath.Join(repoRoot, "justfile"), "--working-directory", dir}
			if tc.recipe == "setup" {
				args = append(args, "--no-deps") // The dependency installers need the real repository.
			}
			cmd := exec.CommandContext(t.Context(), "just", append(args, tc.recipe)...) // #nosec G204 -- fixed recipe names and isolated working directory.
			cmd.Env = append(recipeEnv("PATH=", "CI="), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("just %s: %v\n%s", tc.recipe, err, out)
			}
			remaining := string(out)
			for _, step := range tc.steps {
				_, rest, ok := strings.Cut(remaining, step)
				if !ok {
					t.Fatalf("missing or late progress %q in:\n%s", step, out)
				}
				remaining = rest
			}
		})
	}
}
