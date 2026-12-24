package gaterecipe

import (
	"maps"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

func TestProfileManifestsDriftWorkflowSeparatesNetworkAndIssueRoles(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/profilemanifests-drift.yml", &workflow)
	for _, event := range []string{"pull_request", "schedule", "workflow_dispatch"} {
		if _, present := workflow.On[event]; !present {
			t.Errorf("missing %s event", event)
		}
	}
	if len(workflow.On) != 3 || len(workflow.Permissions) != 0 || len(workflow.Jobs) != 3 {
		t.Fatal("drift requires the three review and fixture events/jobs and no workflow-wide permissions")
	}
	const trusted = "(github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && github.ref == format('refs/heads/{0}', github.event.repository.default_branch)"
	for _, tc := range []struct {
		job, guard, command, mode string
		issueWrite                bool
	}{
		{"fixtures", "github.event_name == 'pull_request'", "just test-profilemanifests </dev/null", "", false},
		{"observe", trusted, "python3 -B tools/profilemanifests/watch_catalogue.py", "observe", false},
		{"review", trusted + " && needs.observe.outputs.revision != ''", "python3 -B tools/profilemanifests/watch_catalogue.py", "review", true},
	} {
		t.Run(tc.job, func(t *testing.T) {
			job := workflow.Jobs[tc.job]
			permissions := map[string]string{"contents": "read"}
			if tc.issueWrite {
				permissions["issues"] = "write"
			}
			if !maps.Equal(job.Permissions, permissions) || strings.TrimSpace(job.If) != tc.guard {
				t.Fatalf("%s permissions or event boundary changed: %v, %q", tc.job, job.Permissions, job.If)
			}
			// The fixtures run a just recipe, which a GitHub-hosted runner has to install first.
			want := 2
			if tc.job == "fixtures" {
				want = 3
			}
			if len(job.Steps) != want {
				t.Fatal("expected only checkout, the hosted just install for fixtures and the named offline, observation or review step")
			}
			checkout, run := job.Steps[0], job.Steps[want-1]
			if tc.job == "fixtures" {
				install := job.Steps[1]
				if install.If != "${{ runner.environment == 'github-hosted' }}" || install.Run != "" || len(install.With) != 0 || len(install.Env) != 0 ||
					!regexp.MustCompile(`^rknightion/\.github/\.github/actions/setup-just@[0-9a-f]{40}$`).MatchString(install.Uses) {
					t.Fatalf("only the pinned hosted just install may precede the fixtures: %q, %q", install.Uses, install.If)
				}
			}
			if !strings.HasPrefix(checkout.Uses, "actions/checkout@") || !reflect.DeepEqual(checkout.With, map[string]any{"persist-credentials": false}) {
				t.Fatal("checkout must use the event revision and never persist credentials")
			}
			if run.Run != tc.command || run.Env["PROFILEMANIFESTS_DRIFT_MODE"] != tc.mode {
				t.Fatalf("unexpected drift command or mode for %s", tc.job)
			}
			if tc.issueWrite {
				expression := func(reference string) string { return "${{ " + reference + " }}" }
				if !reflect.DeepEqual(job.Needs, []any{"observe"}) || !maps.Equal(run.Env, map[string]string{
					"PROFILEMANIFESTS_DRIFT_MODE": "review",
					"GH_TOKEN":                    expression("github.token"),
					"OBSERVED_REVISION":           expression("needs.observe.outputs.revision"),
					"OBSERVED_FINGERPRINT":        expression("needs.observe.outputs.fingerprint"),
				}) {
					t.Fatal("the review role can take only the two validated observation values and the issue token")
				}
			} else if len(run.Env) > 1 || run.Env["GH_TOKEN"] != "" {
				t.Fatal("the fixture and observation roles must not receive an API token")
			}
		})
	}
}
