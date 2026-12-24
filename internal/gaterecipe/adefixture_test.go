package gaterecipe

import (
	"context"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"
)

const (
	adeFixtureStep    = "Run the ADE fixture suites"
	adeFixtureRecipe  = "test-go-ade-fixtures"
	adeFixtureCommand = "just " + adeFixtureRecipe + " </dev/null"
)

func TestHostedADEFixtureRecipeRunsBothTaggedSuites(t *testing.T) {
	t.Parallel()
	f := newFastFixture(t, nil, true)
	run := runScopeRecipe(t, f, adeFixtureRecipe, "GATE_TEST_P=2")
	if run.err != nil {
		t.Fatalf("ADE fixture recipe: %v\n%s", run.err, run.output)
	}
	want := []string{"test -count=1 -v -p 2 -tags=http2legacy,brewmdm_ade_fixture -run ^(TestADEIssuerFixture|TestADEEnrolFixture|TestMountedAccountDriven|TestMountedWatchEnrolmentPairing) ./internal/mdm/enrol ./internal/httpapi ./cmd/brewmdmd"}
	if !reflect.DeepEqual(run.tests, want) {
		t.Fatalf("go test calls = %q, want %q", run.tests, want)
	}
}

func TestHostedADEFixtureWorkflow(t *testing.T) {
	t.Parallel()
	t.Run("pull request", func(t *testing.T) {
		step := hostedADEFixtureStep(t, ".github/workflows/ci.yml", "go-test-fast", "pull_request", "")
		if step.If != "${{ !cancelled() && github.event_name == 'pull_request' && steps.go-test-env.outcome == 'success' }}" {
			t.Fatalf("fixture step must run on PRs after setup succeeds, independent of the race result: %q", step.If)
		}
		for _, tc := range []struct {
			name, path, base string
			wantRun, wantErr bool
		}{
			{"enrol", "internal/mdm/enrol/changed.go", "origin/main", true, false},
			{"machineinfo", "internal/mdm/machineinfo/changed.go", "origin/main", true, false},
			{"adebridge", "internal/mdm/adebridge/changed.go", "origin/main", true, false},
			{"unrelated", "internal/mdm/enrol-other/changed.go", "origin/main", false, false},
			{"unknown base", "README.md", "UNKNOWN", false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFastFixture(t, nil, true)
				f.put(t, tc.path, "changed\n")
				f.git(t, "add", "--", tc.path)
				f.git(t, "commit", "-qm", "change")
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				// Replace only the test invocation, leaving Git and the workflow's shell real.
				cmd := exec.CommandContext(ctx, "bash", "-eo", "pipefail", "-c", `just() { printf 'ran: %s\n' "$*"; }`+"\n"+step.Run) // #nosec G204 -- executes the checked-in workflow step with a stub just.
				cmd.Dir = f.dir
				cmd.Env = append(recipeEnv("GO_FAST_BASE=", "GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM="), "GO_FAST_BASE="+tc.base, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
				out, err := cmd.CombinedOutput()
				if ctx.Err() != nil || (err != nil) != tc.wantErr || strings.Contains(string(out), "ran: "+adeFixtureRecipe+"\n") != tc.wantRun {
					t.Fatalf("workflow command: %v\n%s", err, out)
				}
			})
		}
	})
	t.Run("nightly", func(t *testing.T) {
		step := hostedADEFixtureStep(t, ".github/workflows/nightly-full.yml", "go-repo-readers", "schedule", "go-test-env")
		if step.If != "${{ !cancelled() && steps.go-test-env.outcome == 'success' }}" || strings.TrimSpace(step.Run) != adeFixtureCommand {
			t.Fatalf("nightly must run the fixture recipe once after setup succeeds: if %q, run %q", step.If, step.Run)
		}
	})
}

func hostedADEFixtureStep(t *testing.T, path, jobID, event, setupID string) workflowStep {
	t.Helper()
	var workflow workflowFile
	readYAML(t, path, &workflow)
	if _, ok := workflow.On[event]; !ok {
		t.Fatalf("%s does not run on %s", path, event)
	}
	setup := false
	for _, step := range workflow.Jobs[jobID].Steps {
		if step.Uses == "./.github/actions/go-test-env" && (setupID == "" || step.ID == setupID) {
			setup = true
		}
		if step.Name == adeFixtureStep {
			if !setup {
				t.Fatalf("%s/%s does not set up Go and the pinned protocol before the ADE fixtures", path, jobID)
			}
			return step
		}
	}
	t.Fatalf("%s/%s has no ADE fixture step", path, jobID)
	return workflowStep{}
}
