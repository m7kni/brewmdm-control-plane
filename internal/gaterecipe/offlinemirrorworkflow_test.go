package gaterecipe

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The offline mirror harness needs its own build tag and a container, so no
// ordinary test run reaches it. A workflow has to call it, outside the landing gate.
func TestOfflineMirrorProofRunsOutsideTheLandingGate(t *testing.T) {
	t.Parallel()
	paths, err := filepath.Glob(filepath.Join(repoRoot, ".github/workflows/*.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	var callers []string
	for _, path := range paths {
		name := filepath.Base(path)
		var workflow workflowFile
		readYAML(t, ".github/workflows/"+name, &workflow)
		for _, job := range workflow.Jobs {
			if slices.ContainsFunc(job.Steps, func(step workflowStep) bool {
				return strings.Contains(step.Run, "just test-offline-mirror </dev/null")
			}) {
				callers = append(callers, name)
				if _, nightly := workflow.On["schedule"]; !nightly {
					t.Errorf("%s runs the offline mirror proof but has no schedule", name)
				}
			}
		}
	}
	if len(callers) == 0 || slices.Contains(callers, "ci.yml") {
		t.Errorf("workflows running just test-offline-mirror = %v, want at least one and not ci.yml", callers)
	}
}
