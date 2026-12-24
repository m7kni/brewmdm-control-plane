package gaterecipe

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	bundleDepsStep  = "Download console bundle test dependencies"
	bundleCheckStep = "Check console bundle"
)

func ciStep(t *testing.T, path, jobID, name string) workflowStep {
	t.Helper()
	var workflow workflowFile
	readYAML(t, path, &workflow)
	for _, step := range workflow.Jobs[jobID].Steps {
		if step.Name == name {
			return step
		}
	}
	t.Fatalf("%s/%s has no step %q", path, jobID, name)
	return workflowStep{}
}

// The bundle check is built with the console_bundle tag, so a prefetch without it misses the
// external test dependency that only that tag imports.
func TestWebChecksPrefetchSelectsTheBundleTag(t *testing.T) {
	t.Parallel()
	step := ciStep(t, ".github/workflows/ci.yml", "web-checks", bundleDepsStep)
	command := strings.TrimSuffix(strings.TrimSpace(step.Run), " </dev/null")
	args, ok := strings.CutPrefix(command, "just ")
	if !ok {
		t.Fatalf("prefetch step runs %q, want a just recipe", step.Run)
	}
	run := runRecipe(t, nil, strings.Fields(args)...)
	want := "go list -mod=readonly -tags=http2legacy,console_bundle -deps -test ./internal/webui"
	if run.err != nil || !containsCall(run.calls, want) {
		t.Fatalf("prefetch calls = %q (%v), want %q", run.calls, run.err, want)
	}
}

// An unrelated red step must not skip the prefetch, and the bundle check waits only for it.
func TestWebChecksBundleCheckSurvivesUnrelatedFailures(t *testing.T) {
	t.Parallel()
	const ci = ".github/workflows/ci.yml"
	if setup := ciStep(t, ci, "web-checks", "Verify just comes from the runner image"); setup.ID != "verify-just" {
		t.Errorf("last setup step id = %q, want verify-just", setup.ID)
	}
	deps := ciStep(t, ci, "web-checks", bundleDepsStep)
	if want := "${{ !cancelled() && steps.verify-just.outcome == 'success' }}"; deps.If != want {
		t.Errorf("prefetch if = %q, want %q", deps.If, want)
	}
	if deps.ID != "console-bundle-go-deps" {
		t.Errorf("prefetch id = %q, want console-bundle-go-deps", deps.ID)
	}
	check := ciStep(t, ci, "web-checks", bundleCheckStep)
	if want := "${{ !cancelled() && steps.console-bundle-go-deps.outcome == 'success' }}"; check.If != want {
		t.Errorf("bundle check if = %q, want %q", check.If, want)
	}
}

func TestWebUnitTestsAreTypecheckedAndLinted(t *testing.T) {
	t.Parallel()
	run := runRecipe(t, nil, "typecheck-web")
	if run.err != nil || !containsCall(run.calls, "tsc -p tsconfig.tests.json") {
		t.Errorf("typecheck-web calls = %q (%v), want the web/test project", run.calls, run.err)
	}
	if rules := packageScript(t, "web", "lint:rules"); !strings.Contains(rules, "oxlint src e2e test scripts ") {
		t.Errorf("web lint:rules = %q, want oxlint over test and scripts", rules)
	}
}

func TestEmailWorkerIsFormattedAndLinted(t *testing.T) {
	t.Parallel()
	for script, want := range map[string]string{
		"format:check": "prettier --check 'src/**/*.ts' 'test/**/*.ts' vitest.config.ts",
		"lint:rules":   "oxlint src test vitest.config.ts",
	} {
		if got := packageScript(t, "workers/email-inbound", script); got != want {
			t.Errorf("worker %s = %q, want %q", script, got, want)
		}
	}
	for recipe, dependency := range map[string]string{"fmt-check": "fmt-check-worker", "lint": "lint-worker", "lint-worker": "fmt-check-worker"} {
		cmd := exec.Command("just", "--justfile", filepath.Join(repoRoot, "justfile"), "--show", recipe) // #nosec G204 -- fixed program; test-controlled arguments.
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), dependency) {
			t.Errorf("just %s must depend on %s: %v\n%s", recipe, dependency, err, out)
		}
	}
	for path, jobID := range map[string]string{".github/workflows/ci.yml": "web-checks", ".github/workflows/worker-email-inbound.yml": "worker-check"} {
		step := ciStep(t, path, jobID, "Check worker formatting and lint")
		if strings.TrimSpace(step.Run) != "just lint-worker </dev/null" {
			t.Errorf("%s/%s runs %q, want just lint-worker", path, jobID, step.Run)
		}
	}
}

func packageScript(t *testing.T, dir, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, dir, "package.json")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct{ Scripts map[string]string }
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatalf("parse %s/package.json: %v", dir, err)
	}
	return manifest.Scripts[name]
}
