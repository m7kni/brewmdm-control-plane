package gaterecipe

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const consoleAction = "./.github/actions/console-browser-tests"

type workflowStep struct {
	ID   string
	Name string
	If   string
	Uses string
	Run  string
	With map[string]any
	Env  map[string]string
}

type workflowJob struct {
	Name           string
	If             string
	Needs          any
	Uses           string
	With           map[string]any
	TimeoutMinutes int `yaml:"timeout-minutes"`
	Permissions    map[string]string
	Strategy       struct {
		Matrix   map[string]yaml.Node
		FailFast *bool `yaml:"fail-fast"`
	}
	Steps []workflowStep
}

type workflowFile struct {
	On          map[string]any
	Permissions map[string]string
	Jobs        map[string]workflowJob
}

func readYAML(t *testing.T, rel string, into any) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel)) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(data, into); err != nil {
		t.Fatalf("parse %s: %v", rel, err)
	}
	return data
}

func usesConsoleAction(job workflowJob) bool {
	for _, step := range job.Steps {
		if step.Uses == consoleAction {
			return true
		}
	}
	return false
}

func assertCIRunsTheBrowserSmokeAndRequiresIt(t *testing.T) {
	t.Helper()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	smoke, ok := ci.Jobs["console-smoke"]
	if !ok {
		t.Fatal("ci.yml has no console-smoke job")
	}
	if len(smoke.Strategy.Matrix) != 0 {
		t.Errorf("console-smoke matrix = %v, want none", smoke.Strategy.Matrix)
	}
	if smoke.Name != "Console browser smoke" {
		t.Errorf("console-smoke name = %q", smoke.Name)
	}
	if smoke.TimeoutMinutes != 20 {
		t.Errorf("console-smoke timeout = %d minutes, want 20", smoke.TimeoutMinutes)
	}
	wantIf := "${{ needs.changes.outputs.docs_only != 'true' && needs.changes.outputs.run_web == 'true' }}"
	if smoke.If != wantIf {
		t.Errorf("console-smoke if = %q, want %q", smoke.If, wantIf)
	}
	if !usesConsoleAction(smoke) {
		t.Error("console-smoke does not call " + consoleAction + ": the steps would have a second definition")
	}
	needs, _ := ci.Jobs["ci-success"].Needs.([]any)
	found := false
	for _, n := range needs {
		found = found || n == "console-smoke"
	}
	if !found {
		t.Errorf("ci-success needs %v, want console-smoke among them", needs)
	}
}

func TestBrowserStepsHaveOneDefinitionAndTheProtocolPinStaysWhole(t *testing.T) {
	t.Parallel()
	assertCIRunsTheBrowserSmokeAndRequiresIt(t)
	workflows, err := filepath.Glob(filepath.Join(repoRoot, ".github/workflows/*.yml"))
	if err != nil || len(workflows) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	for _, path := range workflows {
		data, err := os.ReadFile(path) // #nosec G304 -- a workflow file found by Glob in this repository.
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(path)
		var workflow struct {
			Jobs map[string]struct{ Steps []struct{ Uses string } }
		}
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for id, job := range workflow.Jobs {
			for _, step := range job.Steps {
				if step.Uses == consoleAction && (name != "ci.yml" || id != "console-smoke") {
					t.Errorf("%s job %s calls the console browser action; only ci.yml's console-smoke may call it", name, id)
				}
			}
		}
		if strings.Contains(string(data), "test-console-e2e") || strings.Contains(string(data), "test-console-smoke") {
			t.Errorf("%s runs a console browser recipe itself: only %s may, so the steps keep one definition", name, consoleAction)
		}
	}

	var action struct {
		Runs struct {
			Using string
			Steps []workflowStep
		}
	}
	actionText := readYAML(t, ".github/actions/console-browser-tests/action.yml", &action)
	if action.Runs.Using != "composite" {
		t.Errorf("console-browser-tests uses %q, want composite", action.Runs.Using)
	}
	ran := false
	for _, step := range action.Runs.Steps {
		ran = ran || (step.If == "" && step.Run == "just test-console-smoke --with-deps </dev/null")
	}
	if !ran {
		t.Error("console-browser-tests never runs just test-console-smoke --with-deps unconditionally")
	}

	// The rehearsal pin must match the reusable image build and the two test actions.
	ciText, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/ci.yml")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	sha := regexp.MustCompile(`\b[0-9a-f]{40}\b`)
	pins := func(text string) map[string]bool {
		set := map[string]bool{}
		for _, line := range strings.Split(text, "\n") {
			if strings.Contains(line, "ref:") || strings.Contains(line, "PROTOCOL_REF:") || strings.Contains(line, "rev-parse") || strings.HasPrefix(strings.TrimSpace(line), "'") {
				for _, m := range sha.FindAllString(line, -1) {
					set[m] = true
				}
			}
		}
		return set
	}
	goActionText, err := os.ReadFile(filepath.Join(repoRoot, ".github/actions/go-test-env/action.yml")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	inCI := pins(string(ciText))
	if len(inCI) != 1 {
		t.Fatalf("ci.yml pins %d distinct protocol revisions, want exactly one: %v", len(inCI), inCI)
	}
	imageText, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/ci-image.yml")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"console-browser-tests": string(actionText), "go-test-env": string(goActionText), "ci-image.yml": string(imageText)} {
		inAction := pins(text)
		if len(inAction) != 1 {
			t.Errorf("%s pins %d distinct protocol revisions, want exactly one: %v", name, len(inAction), inAction)
		}
		for pin := range inAction {
			if !inCI[pin] {
				t.Errorf("%s pins a protocol revision that ci.yml does not: repin them together", name)
			}
		}
	}
}
