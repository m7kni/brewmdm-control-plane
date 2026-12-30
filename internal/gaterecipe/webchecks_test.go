package gaterecipe

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	step := ciStep(t, ".github/workflows/ci.yml", "web-unit", bundleDepsStep)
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
	if setup := ciStep(t, ci, "web-unit", "Verify just comes from the runner image"); setup.ID != "verify-just" {
		t.Errorf("last setup step id = %q, want verify-just", setup.ID)
	}
	if setup := ciStep(t, ci, "web-unit", "Set up Go"); setup.ID != "bundle-go" ||
		setup.If != "${{ !cancelled() && startsWith(matrix.shard, '1/') && steps.verify-just.outcome == 'success' }}" {
		t.Errorf("bundle Go setup must run on the first shard even if the SPA tests fail: %+v", setup)
	}
	deps := ciStep(t, ci, "web-unit", bundleDepsStep)
	if want := "${{ !cancelled() && steps.bundle-go.outcome == 'success' }}"; deps.If != want {
		t.Errorf("prefetch if = %q, want %q", deps.If, want)
	}
	if deps.ID != "console-bundle-go-deps" {
		t.Errorf("prefetch id = %q, want console-bundle-go-deps", deps.ID)
	}
	check := ciStep(t, ci, "web-unit", bundleCheckStep)
	if want := "${{ !cancelled() && steps.console-bundle-go-deps.outcome == 'success' }}"; check.If != want {
		t.Errorf("bundle check if = %q, want %q", check.If, want)
	}
}

func TestCIWebShardsCoverEveryDiscoveredTest(t *testing.T) {
	t.Parallel()
	const path = ".github/workflows/ci.yml"
	var ci workflowFile
	readYAML(t, path, &ci)
	job := ci.Jobs["web-unit"]
	var shards []string
	matrix := job.Strategy.Matrix["shard"]
	if err := matrix.Decode(&shards); err != nil || len(shards) < 2 || job.If != ci.Jobs["web-checks"].If ||
		job.Strategy.FailFast == nil || *job.Strategy.FailFast {
		t.Fatalf("web matrix must run all its shards on the same events as web checks: %v, %v", job, err)
	}
	step := ciStep(t, path, "web-unit", "Test SPA")
	if step.Run != `just test-web --with-deps "$SHARD" </dev/null` || step.Env["SHARD"] != "${{ matrix.shard }}" {
		t.Fatalf("web matrix does not reach the test runner: %+v", step)
	}
	list := func(shard ...string) []string {
		t.Helper()
		args := append([]string{"web/scripts/run-unit-tests.mjs", "--list"}, shard...)
		cmd := exec.CommandContext(t.Context(), "node", args...) // #nosec G204 -- fixed runner and shard from checked-in CI.
		cmd.Dir = repoRoot
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("list web tests %v: %v\n%s", shard, err, out)
		}
		return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	}
	want := list()
	var got []string
	for _, shard := range shards {
		got = append(got, list("--shard="+shard)...)
	}
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Errorf("the CI matrix covers %d files, want all %d files exactly once", len(got), len(want))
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

func TestEmailWorkerUsesHTTPMethodVocabulary(t *testing.T) {
	t.Parallel()
	source, err := os.ReadFile(filepath.Join(repoRoot, "workers/email-inbound/src/index.ts")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	_, start, found := strings.Cut(string(source), "export default {")
	handler, _, closed := strings.Cut(start, "\n}\n")
	if !found || !closed {
		t.Fatal("email Worker entry point not found")
	}
	const methodAttribute = "'http.request.method'"
	// The OTLP attribute key is not a property access.
	methodAccesses := strings.Count(strings.ReplaceAll(handler, methodAttribute, ""), "request.method")
	if !strings.Contains(handler, "const method = traceHTTPMethod(request.method)") || methodAccesses != 1 {
		t.Fatal("email Worker HTTP method must pass through the trace vocabulary")
	}
	if !strings.Contains(handler, methodAttribute+": method,") {
		t.Fatal("email Worker HTTP method attribute must use the trace vocabulary")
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
