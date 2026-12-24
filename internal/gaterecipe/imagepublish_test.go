package gaterecipe

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Exercise the publisher's coordinate step and check the metadata it hands to
// Buildx, including on retry. The hosted OCI rehearsal covers the image itself.
func TestImagePublisherAttestationInputs(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci.yml", &workflow)
	steps := make(map[string]workflowStep)
	for _, step := range workflow.Jobs["container"].Steps {
		steps[step.ID] = step
	}
	coords := steps["coords"].Run
	if coords == "" {
		t.Fatal("container job has no image coordinate step")
	}

	const provenance = "mode=min"
	const sbom = "generator=registry.example.invalid/scanner@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	outputRef := regexp.MustCompile(`^\$\{\{\s*steps\.coords\.outputs\.([a-z_]+)\s*\}\}$`)
	for _, tc := range []struct {
		name, publish, ref, provenance, sbom string
	}{
		{"main", "true", "main", provenance, sbom},
		{"pull request", "false", "123/merge", "false", "false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			output := filepath.Join(dir, "outputs")
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-c", coords) // #nosec G204 -- checked-in workflow shell, synthetic inputs.
			cmd.Dir = dir
			cmd.Env = []string{
				"PATH=" + os.Getenv("PATH"), "GITHUB_OUTPUT=" + output, "PUBLISH=" + tc.publish,
				"REGISTRY=registry.example.invalid", "REPOSITORY=example/control-plane", "REF_NAME=" + tc.ref,
				"FULL_SHA=" + strings.Repeat("a", 40), "IMAGE_PROVENANCE=" + provenance, "IMAGE_SBOM=" + sbom,
			}
			if log, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("compute image coordinates: %v\n%s", err, log)
			}
			raw, err := os.ReadFile(output) // #nosec G304 -- fixed file in t.TempDir.
			if err != nil {
				t.Fatal(err)
			}
			outputs := make(map[string]string)
			for _, line := range strings.Split(string(raw), "\n") {
				if key, value, ok := strings.Cut(line, "="); ok {
					outputs[key] = value
				}
			}
			for _, id := range []string{"build", "rebuild"} {
				for _, input := range []struct{ name, want string }{{"provenance", tc.provenance}, {"sbom", tc.sbom}} {
					got := fmt.Sprint(steps[id].With[input.name])
					if ref := outputRef.FindStringSubmatch(got); ref != nil {
						got = outputs[ref[1]]
					}
					if got != input.want {
						t.Errorf("%s: %s = %q, want %q", id, input.name, got, input.want)
					}
				}
			}
		})
	}
}
