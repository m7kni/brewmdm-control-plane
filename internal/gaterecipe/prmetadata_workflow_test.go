package gaterecipe

import (
	"slices"
	"strings"
	"testing"
)

func TestPRMetadataWorkflowEnforcesPrivacySweep(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/pr-metadata.yml", &workflow)

	var metadataJobs []string
	for id, job := range workflow.Jobs {
		if strings.HasPrefix(job.Uses, "rknightion/.github/.github/workflows/pr-metadata.yml@") {
			metadataJobs = append(metadataJobs, id)
			if enabled, ok := job.With["check-privacy"].(bool); !ok || !enabled {
				t.Errorf("pr-metadata.yml job %q check-privacy = %v, want true", id, job.With["check-privacy"])
			}
		}
	}
	if len(metadataJobs) == 0 {
		t.Fatal("pr-metadata.yml has no job calling rknightion/.github/.github/workflows/pr-metadata.yml")
	}

	sentinel, ok := workflow.Jobs["pr-metadata-success"]
	if !ok {
		t.Fatal("pr-metadata.yml has no pr-metadata-success job")
	}
	needs, _ := sentinel.Needs.([]any)
	for _, id := range metadataJobs {
		if !slices.Contains(needs, any(id)) {
			t.Errorf("pr-metadata-success needs %v, want %q among them", needs, id)
		}
	}
}
