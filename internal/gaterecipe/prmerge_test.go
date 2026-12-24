package gaterecipe

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func commitBasePolicy(t *testing.T, f *fastFixture) {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(repoRoot, ".github/ci-paths.sh")) // #nosec G304 -- fixed path in this repository.
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, ".github/ci-paths.sh", string(body))
	f.git(t, "add", "--", ".github/ci-paths.sh")
	f.git(t, "commit", "-qm", "base policy")
}

func TestHostedPRMergeCustody(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci.yml", &workflow)
	classifier := prMergeStep(t, workflow, "changes", "Classify changed paths")
	custody := prMergeStep(t, workflow, "go-checks", "Verify migration custody as a squash push")

	f := newFastFixture(t, nil, true)
	commitBasePolicy(t, f)
	oldBase := prMergeGit(t, f, "rev-parse", "HEAD")
	f.git(t, "checkout", "-qb", "topic")
	f.put(t, "docs/topic.md", "topic change\n")
	f.git(t, "add", "--", "docs/topic.md")
	f.git(t, "commit", "-qm", "topic")
	head := prMergeGit(t, f, "rev-parse", "HEAD")
	f.git(t, "checkout", "--detach", oldBase)
	f.git(t, "merge", "-q", "--no-ff", "-m", "old PR merge", head)
	oldMerge := prMergeGit(t, f, "rev-parse", "HEAD")
	f.git(t, "checkout", "-q", "main")
	f.put(t, "db/schema/001.sql", "select 3;\n") // A change on main alone must not select custody.
	f.git(t, "add", "--", "db/schema/001.sql")
	f.git(t, "commit", "-qm", "advance main")
	base := prMergeGit(t, f, "rev-parse", "HEAD")
	f.git(t, "update-ref", "refs/remotes/origin/main", base)
	f.git(t, "checkout", "--detach", base)
	f.git(t, "merge", "-q", "--no-ff", "-m", "current PR merge", head)
	merge := prMergeGit(t, f, "rev-parse", "HEAD")
	tree := prMergeGit(t, f, "rev-parse", "HEAD^{tree}")
	reversed := prMergeGit(t, f, "commit-tree", tree, "-p", head, "-p", base, "-m", "reversed parents")

	f.git(t, "checkout", "--detach", head)
	f.put(t, "db/schema/002.sql", "select 4;\n")
	f.git(t, "add", "--", "db/schema/002.sql")
	f.git(t, "commit", "-qm", "schema change")
	schemaHead := prMergeGit(t, f, "rev-parse", "HEAD")
	f.git(t, "checkout", "--detach", base)
	f.git(t, "merge", "-q", "--no-ff", "-m", "schema PR merge", schemaHead)
	schemaMerge := prMergeGit(t, f, "rev-parse", "HEAD")

	const (
		allChecks = "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\n"
		docsOnly  = "docs_only=true\nrun_web=false\nrun_python=false\nrun_docs=true\nrun_image_rehearsal=false\n"
		schema    = "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=true\nrun_image_rehearsal=false\n"
		check     = "run_custody=true\n"
		skip      = "run_custody=false\n"
		known     = "known_paths=true\n"
		unknown   = "known_paths=false\n"
	)
	for _, tc := range []struct {
		name, checkout, eventSHA, base, head, diagnostic, want, baseRef string
	}{
		{"fresh event after main advances", merge, merge, base, head, "", docsOnly + skip + known, "main"},
		{"fresh schema change", schemaMerge, schemaMerge, base, schemaHead, "", schema + check + known, "main"},
		{"wrong checkout SHA", merge, oldMerge, base, head, "checkout SHA differs from the event merge SHA", allChecks + check + unknown, "main"},
		{"stale event base", merge, merge, oldBase, head, "first parent differs from the event base SHA", allChecks + skip + unknown, "main"},
		{"stale event base with schema change", schemaMerge, schemaMerge, oldBase, schemaHead, "first parent differs from the event base SHA", allChecks + check + unknown, "main"},
		{"stale release base", merge, merge, oldBase, head, "first parent differs from the event base SHA", allChecks + skip + unknown, "release"},
		{"stale release base with schema change", schemaMerge, schemaMerge, oldBase, schemaHead, "first parent differs from the event base SHA", allChecks + check + unknown, "release"},
		{"wrong PR head", merge, merge, base, oldBase, "second parent differs from the event PR head SHA", allChecks + check + unknown, "main"},
		{"reversed parents", reversed, reversed, base, head, "second parent differs from the event PR head SHA", allChecks + check + unknown, "main"},
		{"not a two-parent merge", head, head, base, head, "not a verifiable two-parent merge", allChecks + check + unknown, "main"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.git(t, "checkout", "--detach", tc.checkout)
			scratch := t.TempDir()
			outputs := filepath.Join(scratch, "outputs")
			env := append(recipeEnv("GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM="),
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_NO_REPLACE_OBJECTS=1",
				"EVENT=pull_request", "GITHUB_BASE_REF="+tc.baseRef, "GITHUB_REF=refs/pull/1/merge", "PR_NUMBER=1",
				"GITHUB_SHA="+tc.eventSHA, "BASE_SHA="+tc.base, "HEAD_SHA="+tc.head,
				"GITHUB_OUTPUT="+outputs, "RUNNER_TEMP="+scratch, "EXPECTED_TREE="+prMergeGit(t, f, "rev-parse", "HEAD^{tree}"))
			// Exercise custody directly even when the classifier would skip it, so a
			// change to path selection cannot hide a broken merge identity check. Go calls are
			// stubbed, to check they run in the verified squash view and never on a refusal.
			out, err := runPRMergeStep(t, f, env, `go() {
  printf 'Go invoked: %s\n' "$*"
  [[ "$(git show -s --format='%T %P' HEAD)" == "$EXPECTED_TREE $BASE_SHA" ]]
}`+"\n"+custody)
			if tc.diagnostic == "" {
				if err != nil || !strings.Contains(out, "Go invoked: run -mod=readonly ./tools/migrationcheck\n") ||
					!strings.Contains(out, "Go invoked: test -mod=readonly -count=1 -v ./tools/migrationcheck -run ^(TestGateBatchStillRequiresMerge|TestGateAcceptsCleanHeadAgainstFirstParent)$\n") {
					t.Errorf("custody did not check the squash view: %v\n%s", err, out)
				}
			} else {
				if err == nil || !strings.Contains(out, tc.diagnostic) || strings.Contains(out, "Go invoked:") {
					t.Errorf("custody did not refuse with %q before invoking Go: %v\n%s", tc.diagnostic, err, out)
				}
				for _, oid := range []string{tc.eventSHA, tc.base, tc.head} {
					if strings.Contains(out, oid) {
						t.Error("custody refusal exposed an event input")
					}
				}
			}
			if out, err := runPRMergeStep(t, f, env, classifier); err != nil {
				t.Fatalf("path classifier: %v\n%s", err, out)
			}
			result, err := os.ReadFile(outputs) // #nosec G304 -- path inside t.TempDir.
			if err != nil || string(result) != tc.want {
				t.Errorf("path classifier = %q, want %q: %v", result, tc.want, err)
			}
		})
	}
}

func prMergeStep(t *testing.T, workflow workflowFile, job, name string) string {
	t.Helper()
	for _, step := range workflow.Jobs[job].Steps {
		if step.Name == name && step.Run != "" {
			return step.Run
		}
	}
	t.Fatalf("workflow job %q has no run step %q", job, name)
	return ""
}

func prMergeGit(t *testing.T, f *fastFixture, args ...string) string {
	t.Helper()
	out, err := f.gitCmd(args...).CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func runPRMergeStep(t *testing.T, f *fastFixture, env []string, script string) (string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-eo", "pipefail", "-c", script) // #nosec G204 -- checked-in workflow shell with synthetic inputs.
	cmd.Dir, cmd.Env = f.dir, env
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("workflow step timed out: %v\n%s", ctx.Err(), out)
	}
	return string(out), err
}

func TestPathClassifierTreatsAgentsMDAsDocsOnly(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci.yml", &workflow)
	classifier := prMergeStep(t, workflow, "changes", "Classify changed paths")

	for _, tc := range []struct {
		name             string
		files            map[string]string
		want             string
		noBasePolicy     bool
		brokenBasePolicy bool
	}{
		{
			name:             "broken base policy discards partial output and runs every check",
			files:            map[string]string{"docs/first.md": "first\n"},
			want:             "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\nrun_custody=true\nknown_paths=false\n",
			brokenBasePolicy: true,
		},
		{
			name:  "query and command guide keep normal Go checks",
			files: map[string]string{"db/queries/device/list.sql": "change", "cmd/tool/README.md": "change"},
			want:  "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=false\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "shared test fixtures also select web",
			files: map[string]string{"internal/mdm/testdata/example.json": "change", "internal/report/csv_columns.json": "change"},
			want:  "docs_only=false\nrun_web=true\nrun_python=false\nrun_docs=false\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "Python fixture still selects Python",
			files: map[string]string{"internal/example/testdata/setup.py": "change"},
			want:  "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=false\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "shared limits also select web",
			files: map[string]string{"internal/mdm/example-limits.v1.json": "change"},
			want:  "docs_only=false\nrun_web=true\nrun_python=false\nrun_docs=false\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "validator inputs also select the rehearsal",
			files: map[string]string{"internal/sbom/validation/VALIDATORS.lock": "change"},
			want:  "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=false\nrun_image_rehearsal=true\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "new query and unknown input run everything",
			files: map[string]string{"db/queries/example.sql": "change", "internal/new.kind": "change"},
			want:  "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\nrun_custody=true\nknown_paths=false\n",
		},
		{
			name:         "missing base policy runs every check",
			files:        map[string]string{"docs/first.md": "first\n"},
			want:         "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\nrun_custody=true\nknown_paths=false\n",
			noBasePolicy: true,
		},
		{
			name:  "a change to the Go selection recipe runs every check",
			files: map[string]string{"justfile": "test-go-scope:\n    echo mode targeted\n"},
			want:  "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\nrun_custody=true\nknown_paths=false\n",
		},
		{
			name:  "unknown path alongside Go code runs every check",
			files: map[string]string{"new-tree/new.kind": "future\n", "internal/example/foo.go": "package example\n"},
			want:  "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\nrun_custody=true\nknown_paths=false\n",
		},
		{
			name:  "a change to the classifier cannot select its own jobs",
			files: map[string]string{".github/ci-paths.sh": "echo docs_only=true\n"},
			want:  "docs_only=false\nrun_web=true\nrun_python=true\nrun_docs=true\nrun_image_rehearsal=true\nrun_custody=true\nknown_paths=false\n",
		},
		{
			name:  "AGENTS.md alone is docs_only",
			files: map[string]string{"AGENTS.md": "standing ruling\n"},
			want:  "docs_only=true\nrun_web=false\nrun_python=false\nrun_docs=true\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "AGENTS.md alongside docs markdown is docs_only",
			files: map[string]string{"AGENTS.md": "standing ruling\n", "docs/note.md": "note\n"},
			want:  "docs_only=true\nrun_web=false\nrun_python=false\nrun_docs=true\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "AGENTS.md alongside unrelated Go code runs normal checks",
			files: map[string]string{"AGENTS.md": "standing ruling\n", "internal/example/foo.go": "package example\n"},
			want:  "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=true\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "the site manifest alone runs the documentation job",
			files: map[string]string{"docs.toml": "[site]\n"},
			want:  "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=true\nrun_image_rehearsal=false\nrun_custody=false\nknown_paths=true\n",
		},
		{
			name:  "migration snapshots require custody",
			files: map[string]string{"db/migrations/snapshots/prior.sql.gz": "prior snapshot"},
			want:  "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=false\nrun_image_rehearsal=false\nrun_custody=true\nknown_paths=true\n",
		},
		{
			name:  "editing the image verifier selects the private rehearsal",
			files: map[string]string{"tools/imageverify/main.go": "package main\n"},
			want:  "docs_only=false\nrun_web=false\nrun_python=false\nrun_docs=false\nrun_image_rehearsal=true\nrun_custody=false\nknown_paths=true\n",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFastFixture(t, nil, true)
			if tc.brokenBasePolicy {
				f.put(t, ".github/ci-paths.sh", "echo docs_only=true >> \"$GITHUB_OUTPUT\"\nexit 2\n")
				f.git(t, "add", "--", ".github/ci-paths.sh")
				f.git(t, "commit", "-qm", "broken base policy")
			} else if !tc.noBasePolicy {
				commitBasePolicy(t, f)
			}
			base := prMergeGit(t, f, "rev-parse", "HEAD")
			f.git(t, "checkout", "-qb", "topic")
			for path, content := range tc.files {
				f.put(t, path, content)
				f.git(t, "add", "--", path)
			}
			f.git(t, "commit", "-qm", "topic")
			head := prMergeGit(t, f, "rev-parse", "HEAD")
			f.git(t, "checkout", "--detach", base)
			f.git(t, "merge", "-q", "--no-ff", "-m", "PR merge", head)
			merge := prMergeGit(t, f, "rev-parse", "HEAD")

			scratch := t.TempDir()
			outputs := filepath.Join(scratch, "outputs")
			env := append(recipeEnv("GIT_CONFIG_GLOBAL=", "GIT_CONFIG_SYSTEM="),
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_NO_REPLACE_OBJECTS=1",
				"EVENT=pull_request", "GITHUB_BASE_REF=main", "GITHUB_REF=refs/pull/1/merge", "PR_NUMBER=1",
				"GITHUB_SHA="+merge, "BASE_SHA="+base, "HEAD_SHA="+head,
				"GITHUB_OUTPUT="+outputs, "RUNNER_TEMP="+scratch)

			if out, err := runPRMergeStep(t, f, env, classifier); err != nil {
				t.Fatalf("path classifier: %v\n%s", err, out)
			}
			result, err := os.ReadFile(outputs) // #nosec G304 -- path inside t.TempDir.
			if err != nil || string(result) != tc.want {
				t.Errorf("path classifier = %q, want %q: %v", result, tc.want, err)
			}
		})
	}
}

// Documentation is left out of the Go jobs, so the tests that read it need a job
// of their own, and the required check has to fail when that job does not pass.
func TestCIRunsTheDocumentationTestsAndRequiresThem(t *testing.T) {
	t.Parallel()
	var workflow workflowFile
	readYAML(t, ".github/workflows/ci.yml", &workflow)
	job := workflow.Jobs["docs-tests"]
	if want := "${{ needs.changes.outputs.run_docs == 'true' }}"; job.If != want {
		t.Errorf("docs-tests if = %q, want %q", job.If, want)
	}
	if !slices.ContainsFunc(job.Steps, func(step workflowStep) bool { return step.Run == "just test-docs </dev/null" }) {
		t.Error("docs-tests must run just test-docs")
	}
	// The shared check fails a page with no kind or reader, a dead link and a missing heading.
	// An input would let it warn instead of fail.
	if !slices.ContainsFunc(job.Steps, func(step workflowStep) bool {
		return strings.HasPrefix(step.Uses, "rknightion/.github/.github/actions/docs-check@") && len(step.With) == 0
	}) {
		t.Error("docs-tests must run the shared docs check with its failing defaults")
	}
	needs, _ := workflow.Jobs["ci-success"].Needs.([]any)
	if !slices.Contains(needs, any("docs-tests")) {
		t.Errorf("ci-success needs %v, want docs-tests among them", needs)
	}

	gate := prMergeStep(t, workflow, "ci-success", "Fail if a required check did not run")
	f := newFastFixture(t, nil, true)
	others := []string{"GO_BUILD", "GO_LINT", "GO_CHECKS", "GO_GUARDS", "WEB_CHECKS", "PYTHON_CHECKS", "SPEC_CHECKS", "WEB_UNIT", "GO_FAST", "GO_RACE", "CONSOLE_SMOKE", "CONTAINER"}
	for _, tc := range []struct {
		name, docsOnly, runDocs, other, result string
		pass                                   bool
	}{
		{"documentation only, tests passed", "true", "true", "skipped", "success", true},
		{"documentation only, tests skipped", "true", "true", "skipped", "skipped", false},
		{"documentation and code, tests passed", "false", "true", "success", "success", true},
		{"documentation and code, tests failed", "false", "true", "success", "failure", false},
		{"no documentation, tests skipped", "false", "false", "success", "skipped", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := append(recipeEnv(), "CHANGES=success", "DOCS_ONLY="+tc.docsOnly, "RUN_DOCS="+tc.runDocs, "DOC_TESTS="+tc.result)
			mode, run := "split", "true"
			if tc.docsOnly == "true" {
				mode, run = "docs", "false"
			}
			env = append(env, "GO_SCOPE=success", "GO_MODE="+mode, "RUN_WEB="+run, "RUN_PYTHON="+run, "REHEARSAL_REQUIRED=false", "REHEARSAL=skipped", "PUBLISH=false", "CONTAINER_PUBLISH=skipped")
			for _, name := range others {
				env = append(env, name+"="+tc.other)
			}
			out, err := runPRMergeStep(t, f, env, gate)
			if (err == nil) != tc.pass {
				t.Errorf("required check passed = %t, want %t: %v\n%s", err == nil, tc.pass, err, out)
			}
		})
	}
}

func TestCIStartsGoScopeBesideChanges(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	scope := ci.Jobs["go-test-scope"]
	if scope.Needs != nil {
		t.Errorf("Go scope waits for %v, want it to start alongside Changes", scope.Needs)
	}
	classifier := prMergeStep(t, ci, "changes", "Classify changed paths")
	if !strings.Contains(classifier, `git show "$BASE_SHA:.github/ci-paths.sh"`) {
		t.Error("path selection does not read the base commit")
	}
	if !slices.ContainsFunc(scope.Steps, func(step workflowStep) bool { return step.ID == "classify" && step.Run == classifier }) {
		t.Error("Go scope does not use the same base classifier")
	}
}

func TestCISuccessRefusesMissingAndUnknownResults(t *testing.T) {
	t.Parallel()
	var ci workflowFile
	readYAML(t, ".github/workflows/ci.yml", &ci)
	gate := prMergeStep(t, ci, "ci-success", "Fail if a required check did not run")
	env := []string{"CHANGES=success", "DOCS_ONLY=false", "RUN_WEB=true", "RUN_PYTHON=true", "RUN_DOCS=false", "DOC_TESTS=skipped", "GO_BUILD=success", "GO_LINT=success", "GO_CHECKS=success", "GO_GUARDS=success", "WEB_CHECKS=success", "WEB_UNIT=success", "CONSOLE_SMOKE=success", "CONTAINER=success", "GO_SCOPE=success", "GO_MODE=split", "GO_FAST=success", "GO_RACE=success", "SPEC_CHECKS=success", "PYTHON_CHECKS=success", "REHEARSAL_REQUIRED=false", "REHEARSAL=skipped", "PUBLISH=false", "CONTAINER_PUBLISH=skipped"}
	for _, bad := range []string{"", "CHANGES=", "RUN_WEB=", "RUN_PYTHON=maybe", "GO_MODE=other", "GO_BUILD=skipped", "GO_LINT=skipped", "GO_GUARDS=skipped", "CONTAINER=skipped", "CONTAINER_PUBLISH=success", "WEB_UNIT=", "WEB_UNIT=skipped", "WEB_UNIT=failure", "WEB_UNIT=cancelled", "DOC_TESTS=unknown", "REHEARSAL="} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", gate) // #nosec G204 -- fixed workflow step and synthetic results.
		cmd.Env = env
		if bad != "" {
			cmd.Env = append(cmd.Env, bad)
		}
		if out, err := cmd.CombinedOutput(); (err == nil) != (bad == "") {
			t.Errorf("%q: gate returned %v: %s", bad, err, out)
		}
	}

	// On main the publishing job replaces the pull request build, and must have passed.
	main := append(slices.Clone(env), "PUBLISH=true", "CONTAINER=skipped", "CONTAINER_PUBLISH=success")
	for _, bad := range []string{"", "CONTAINER_PUBLISH=skipped", "CONTAINER_PUBLISH=failure", "CONTAINER_PUBLISH=", "CONTAINER=success"} {
		cmd := exec.CommandContext(t.Context(), "bash", "-euo", "pipefail", "-c", gate) // #nosec G204 -- fixed workflow step and synthetic results.
		cmd.Env = main
		if bad != "" {
			cmd.Env = append(slices.Clone(main), bad)
		}
		if out, err := cmd.CombinedOutput(); (err == nil) != (bad == "") {
			t.Errorf("main, %q: gate returned %v: %s", bad, err, out)
		}
	}
}
