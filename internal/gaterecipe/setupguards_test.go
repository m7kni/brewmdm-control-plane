package gaterecipe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A check whose setup failed must not start, and an unrelated red check must not skip it. So each
// check carries a status function, which drops the implicit success(), plus the outcome of the
// last setup step it needs.
func TestCheckStepsWaitForTheirSetup(t *testing.T) {
	t.Parallel()
	const ci = ".github/workflows/ci.yml"
	after := func(id string) string { return "${{ !cancelled() && steps." + id + ".outcome == 'success' }}" }
	for _, job := range []struct {
		id     string
		setup  map[string]string // step id by setup step name
		checks map[string]string // if by check step name
	}{
		{
			id: "go-checks",
			setup: map[string]string{
				"Set up Go and just":           "go-env",
				"Ensure the pinned sqlc":       "sqlc",
				"Ensure the pinned actionlint": "actionlint",
			},
			checks: map[string]string{
				"Ensure the pinned actionlint":              after("go-env"),
				"Check Go and justfile formatting":          after("go-env"),
				"Verify migration custody as a squash push": "${{ !cancelled() && steps.go-env.outcome == 'success' && github.event_name == 'pull_request' && needs.changes.outputs.run_custody != 'false' }}",
				"Vet the tagged Go packages":                after("go-env"),
				"Check Go store imports":                    after("go-env"),
				"Verify generated artifacts":                after("sqlc"),
				"Check Go third-party notices":              after("go-env"),
				"Check workflow policy":                     after("actionlint"),
				"Provision checksum-locked validators":      after("go-env"),
			},
		},
		{
			id: "go-lint",
			setup: map[string]string{
				"Ensure the pinned golangci-lint": "golangci",
				"Lint":                            "go-lint",
			},
			checks: map[string]string{
				"Read memory before Go lint": after("golangci"),
				"Lint":                       after("golangci"),
				"Read memory after Go lint":  "${{ always() && steps.go-lint.outcome != 'skipped' }}",
			},
		},
		{
			id:    "web-checks",
			setup: map[string]string{"Verify just comes from the runner image": "verify-just"},
			checks: map[string]string{
				"Check formatting":                  after("verify-just"),
				"Typecheck SPA and test projects":   after("verify-just"),
				"Typecheck worker":                  after("verify-just"),
				"Test worker":                       after("verify-just"),
				"Check console third-party notices": after("verify-just"),
				"Lint SPA":                          after("verify-just"),
				"Check worker formatting and lint":  after("verify-just"),
			},
		},
	} {
		var workflow workflowFile
		readYAML(t, ci, &workflow)
		seen := map[string]bool{}
		for _, step := range workflow.Jobs[job.id].Steps {
			if id, ok := job.setup[step.Name]; ok && step.ID != id {
				t.Errorf("%s step %q id = %q, want %q", job.id, step.Name, step.ID, id)
			}
			want, ok := job.checks[step.Name]
			if ok {
				seen[step.Name] = true
				if step.If != want {
					t.Errorf("%s step %q if = %q, want %q", job.id, step.Name, step.If, want)
				}
			} else if strings.Contains(step.If, "cancelled()") || strings.Contains(step.If, "always()") {
				t.Errorf("%s step %q runs on a status function and is not listed here with its setup: %q", job.id, step.Name, step.If)
			}
		}
		if len(seen) != len(job.checks) {
			t.Errorf("%s has %d of the %d listed checks", job.id, len(seen), len(job.checks))
		}
	}
}

func TestCIGoLintRunsEveryLeg(t *testing.T) {
	t.Parallel()
	const ci = ".github/workflows/ci.yml"
	cmd := exec.CommandContext(t.Context(), "just", "--show", "lint-go")
	cmd.Dir = repoRoot
	cmd.Env = recipeEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("read lint-go dependencies: %v\n%s", err, out)
	}
	for _, leg := range []struct{ job, step, recipe string }{
		{"go-checks", "Vet the tagged Go packages", "_lint-go-vet"},
		{"go-lint", "Lint", "_lint-go-analysis"},
		{"go-checks", "Check Go store imports", "_lint-go-store-imports"},
	} {
		step := ciStep(t, ci, leg.job, leg.step)
		if step.Run != "just "+leg.recipe+" </dev/null" || !strings.Contains(string(out), leg.recipe) {
			t.Errorf("%s must run the %s part of lint-go: %q, %q", leg.step, leg.recipe, step.Run, out)
		}
	}
	read := ciStep(t, ci, "go-lint", "Lint")
	write := ciStep(t, ".github/workflows/go-test-cache.yml", "compile", "Warm lint exports and analysis")
	if read.Env["GOFLAGS"] != write.Env["GOFLAGS"] || !strings.Contains(read.Env["GOFLAGS"], "-p=2") ||
		!strings.Contains(write.Run, "just _ci-go-lint-exports") || !strings.Contains(write.Run, "just lint-go") {
		t.Error("the cache writer must warm the same full lint graph under the reader's compiler flags")
	}
}

// Notice generation, the self-contained mirror proof and compile-only package storage setup do
// not use the composite action's test runtime or its container cleanup.
func TestNonTestGoSetupCallersSkipTestRuntime(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ workflow, job string }{
		{"renovate-notices.yml", "generate"},
		{"offline-mirror.yml", "offline-mirror"},
		{"package-storage.yml", "build"},
	} {
		t.Run(tc.workflow, func(t *testing.T) {
			var workflow workflowFile
			readYAML(t, ".github/workflows/"+tc.workflow, &workflow)
			found := false
			for _, step := range workflow.Jobs[tc.job].Steps {
				switch step.Uses {
				case "./.github/actions/go-test-env":
					found = true
					if got := step.With["test-runtime"]; got != "false" {
						t.Errorf("%s: test-runtime = %v, want string false", tc.job, got)
					}
				case "./.github/actions/go-test-cleanup":
					t.Errorf("%s: unexpected go-test-cleanup step", tc.job)
				}
			}
			if !found {
				t.Errorf("%s: missing go-test-env step", tc.job)
			}
		})
	}
}

// go-test-fast runs no test on a full-mode pull request that leaves the ADE paths alone, so it
// must not set up the test environment then. Anything it cannot rule out sets it up.
func TestGoFastSetsUpOnlyWhenItHasTests(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci.yml", &workflow)
	var decide workflowStep
	setup := false
	for _, step := range workflow.Jobs["go-test-fast"].Steps {
		if step.ID == "fast-env" {
			decide = step
		}
		if step.Uses == "./.github/actions/go-test-env" {
			setup = true
			if want := "steps.fast-env.outputs.needed != 'false'"; decide.Run == "" || step.If != want {
				t.Fatalf("go-test-fast sets up the Go test environment with if = %q, want %q after the fast-env step", step.If, want)
			}
		}
	}
	if !setup || decide.If != "" {
		t.Fatalf("go-test-fast must decide unconditionally and then set up: set up %v, decision if %q", setup, decide.If)
	}
	for _, tc := range []struct {
		name, mode, event, path, base string
		needed                        bool
	}{
		{"full, unrelated", "full", "pull_request", "internal/mdm/enrol-other/changed.go", "origin/main", false},
		{"full, enrol", "full", "pull_request", "internal/mdm/enrol/changed.go", "origin/main", true},
		{"full, machineinfo", "full", "pull_request", "internal/mdm/machineinfo/changed.go", "origin/main", true},
		{"full, adebridge", "full", "pull_request", "internal/mdm/adebridge/changed.go", "origin/main", true},
		// The fixture step then fails on the same diff, as before.
		{"full, unknown base", "full", "pull_request", "README.md", "UNKNOWN", true},
		{"full dispatch has no tests here", "full", "workflow_dispatch", "README.md", "UNKNOWN", false},
		{"targeted", "targeted", "pull_request", "README.md", "origin/main", true},
		{"split without ADE changes", "split", "pull_request", "README.md", "origin/main", false},
		{"deferred on main", "deferred", "push", "README.md", "origin/main", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFastFixture(t, nil, true)
			f.put(t, tc.path, "changed\n")
			f.git(t, "add", "--", tc.path)
			f.git(t, "commit", "-qm", "change")
			output := filepath.Join(t.TempDir(), "output")
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "bash", "-eo", "pipefail", "-c", decide.Run) // #nosec G204 -- executes the checked-in workflow step.
			cmd.Dir = f.dir
			cmd.Env = append(recipeEnv("GO_FAST_BASE=", "GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM=", "GITHUB_OUTPUT="),
				"GO_FAST_BASE="+tc.base, "GO_MODE="+tc.mode, "EVENT="+tc.event, "GITHUB_OUTPUT="+output,
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("decision step: %v\n%s", err, out)
			}
			got, err := os.ReadFile(output) // #nosec G304 -- this test's own file.
			want := "needed=false\n"
			if tc.needed {
				want = "needed=true\n"
			}
			if err != nil || string(got) != want {
				t.Fatalf("output = %q (%v), want %q", got, err, want)
			}
		})
	}
}
