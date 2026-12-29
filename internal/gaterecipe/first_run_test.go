package gaterecipe

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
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
	justfileBytes, err := os.ReadFile(filepath.Join(repoRoot, "justfile")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatalf("read justfile: %v", err)
	}
	m := regexp.MustCompile(`(?m)^arbitre_version\s*:=\s*"v?([0-9.]+)"$`).FindSubmatch(justfileBytes)
	if len(m) != 2 {
		t.Fatalf("arbitre_version not found in justfile")
	}
	arbitreStub := "#!/bin/sh\necho '" + string(m[1]) + "'\n"
	if err := os.WriteFile(filepath.Join(dir, "arbitre"), []byte(arbitreStub), 0o700); err != nil { // #nosec G306,G703 -- fixed executable stub in private test temp directory.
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
