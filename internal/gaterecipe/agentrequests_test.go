package gaterecipe

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestNightlyAgentRequestsComparison(t *testing.T) {
	t.Parallel()
	step := ciStep(t, ".github/workflows/nightly-full.yml", "go-repo-readers", "Compare the agent request list with the Mac agent's copy")
	if strings.TrimSpace(step.Run) != "just check-agent-requests-copy </dev/null" {
		t.Fatalf("nightly comparison runs %q", step.Run)
	}

	// Run the nightly recipe and the real diff without a network dependency.
	f := fastFixture{dir: t.TempDir()}
	f.put(t, "internal/httpapi/testdata/agent-requests.v1.json", "{\"path\":\"/old\"}\n")
	const curl = `#!/bin/sh
set -eu
while [ "$1" != --output ]; do shift; done
test "$3" = https://raw.githubusercontent.com/m7kni/brewmdm-macos-agent/main/Tests/Fixtures/agent-requests.v1.json
if [ "$STUB_PATH" = unavailable ]; then echo "download failed" >&2; exit 22; fi
printf '{"path":"%s"}\n' "$STUB_PATH" > "$2"
`
	if err := os.WriteFile(filepath.Join(f.dir, "curl"), []byte(curl), 0o700); err != nil { // #nosec G306 -- executable stub in a test temp dir.
		t.Fatal(err)
	}
	run := func(remote string) (string, error) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), "just", "--justfile", filepath.Join(repoRoot, "justfile"), "--working-directory", f.dir, "check-agent-requests-copy") // #nosec G204 -- fixed recipe and a test temp directory.
		cmd.Env = append(recipeEnv("PATH=", "STUB_PATH="), "PATH="+f.dir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_PATH="+remote)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("/old"); err != nil {
		t.Fatalf("identical copies: %v\n%s", err, out)
	}
	if out, err := run("unavailable"); err == nil || !strings.Contains(out, "download failed") || strings.Contains(out, "change both repositories") {
		t.Fatalf("failed download: %v\n%s", err, out)
	}
	out, err := run("/new")
	if err == nil {
		t.Fatal("different requests passed")
	}
	for _, want := range []string{"--- control-plane/agent-requests.v1.json", "+++ macOS-agent/agent-requests.v1.json", `-{"path":"/old"}`, `+{"path":"/new"}`, "change both repositories together"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in difference:\n%s", want, out)
		}
	}
}
