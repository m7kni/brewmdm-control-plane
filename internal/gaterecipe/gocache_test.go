package gaterecipe

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The repository has 10 GB of Actions cache. On a GitHub-hosted runner each Go build cache is several
// gigabytes, so a second writer, or a setup-go that saves its own unscoped copy for every go.mod,
// evicts the one the race tests need. Nothing then fails: the shards only get slow.
func TestEachGoBuildCacheHasOneWriter(t *testing.T) {
	t.Parallel()
	type file struct {
		Jobs map[string]workflowJob
		Runs struct{ Steps []workflowStep }
	}
	var paths []string
	for _, pattern := range []string{".github/workflows/*.yml", ".github/actions/*/action.yml"} {
		found, err := filepath.Glob(filepath.Join(repoRoot, pattern))
		if err != nil || len(found) == 0 {
			t.Fatalf("%s: no files found: %v", pattern, err)
		}
		paths = append(paths, found...)
	}
	const cacheEnv = "./.github/actions/go-build-cache"
	writers := map[string][]string{}
	check := func(where string, step workflowStep) {
		switch {
		case strings.HasPrefix(step.Uses, "actions/setup-go@"):
			if step.With["cache"] != false {
				t.Errorf("%s: actions/setup-go must set cache: false, or it saves an unscoped cache of its own", where)
			}
		case step.Uses == cacheEnv:
			if step.If != "${{ steps.pool-cache.outputs.used != 'true' }}" {
				t.Errorf("%s: a job on the pool cache must not also use the Actions cache", where)
			}
		case strings.HasPrefix(step.Uses, "rknightion/.github/.github/actions/setup-go@"):
			if where != "actions/go-build-cache/action.yml" || step.With["save"] != nil {
				t.Errorf("%s: use the shared Go setup read-only inside the build cache action", where)
			}
		case strings.HasPrefix(step.Uses, "actions/cache@"):
			t.Errorf("%s: implicit post-job saves can include test results", where)
		case strings.HasPrefix(step.Uses, "actions/cache/save@"):
			if step.If != "${{ steps.budget.outputs.save == 'true' }}" || step.With["path"] != "${{ runner.temp }}/go-compile" || step.With["key"] != "${{ steps.setup.outputs.cache-key }}" {
				t.Errorf("%s: save only the compiler directory under the restored key", where)
			}
			writers["compiler"] = append(writers["compiler"], where)

		}
	}
	for _, path := range paths {
		data, err := os.ReadFile(path) // #nosec G304 -- a workflow or action found by Glob in this repository.
		if err != nil {
			t.Fatal(err)
		}
		var parsed file
		if err := yaml.Unmarshal(data, &parsed); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		rel, err := filepath.Rel(filepath.Join(repoRoot, ".github"), path)
		if err != nil {
			t.Fatal(err)
		}
		for id, job := range parsed.Jobs {
			for _, step := range job.Steps {
				check(rel+" "+id, step)
			}
		}
		for _, step := range parsed.Runs.Steps {
			check(rel, step)
		}
	}
	want := map[string][]string{
		"compiler": {"workflows/go-test-cache.yml compile"},
	}
	if !reflect.DeepEqual(writers, want) {
		t.Errorf("Go build cache writers = %v, want %v", writers, want)
	}
}

func TestGoCacheOnlyWarmsMain(t *testing.T) {
	t.Parallel()
	var wf workflowFile
	readYAML(t, ".github/workflows/go-test-cache.yml", &wf)
	job := wf.Jobs["compile"]
	if job.If != "${{ github.ref == 'refs/heads/main' && (github.event_name == 'workflow_dispatch' || (!github.event.repository.private && (github.event_name == 'schedule' || github.event_name == 'push'))) }}" {
		t.Errorf("cache writer must allow only main on manual, public scheduled or public push runs, got %s", job.If)
	}
	if len(wf.On) != 3 {
		t.Errorf("cache writer must trigger only on push, schedule and workflow_dispatch, got %v", wf.On)
	}
	for _, event := range []string{"schedule", "workflow_dispatch"} {
		if _, ok := wf.On[event]; !ok {
			t.Errorf("missing cache writer trigger %s", event)
		}
	}
	wantPush := map[string]any{
		"branches": []any{"main"},
		"paths":    []any{"go.mod", "go.sum", "justfile", ".golangci.yml", ".github/actions/go-build-cache/action.yml", ".github/workflows/go-test-cache.yml"},
	}
	if !reflect.DeepEqual(wf.On["push"], wantPush) {
		t.Errorf("cache writer must run on changes to the key's files on main, got push: %v", wf.On["push"])
	}
	var setup workflowStep
	for _, step := range job.Steps {
		if step.ID == "setup" {
			setup = step
		}
	}
	if setup.Uses != "./.github/actions/go-test-env" || setup.With["restore-fallback"] != "false" {
		t.Errorf("cache writer must opt out of fallback archives, got setup: %v", setup.With)
	}
	var modes []string
	matrix := job.Strategy.Matrix["mode"]
	if err := matrix.Decode(&modes); err != nil || !reflect.DeepEqual(modes, []string{"race", "plain"}) {
		t.Fatalf("want one writer per compiler mode, race first, got %v: %v", modes, err)
	}
}

func TestGoCacheSeparatesDependenciesAndBuildFlags(t *testing.T) {
	t.Parallel()
	var action struct {
		Inputs  map[string]map[string]string
		Outputs map[string]map[string]string
		Runs    struct{ Steps []workflowStep }
	}
	readYAML(t, ".github/actions/go-build-cache/action.yml", &action)
	var keyStep string
	var restore workflowStep
	for _, step := range action.Runs.Steps {
		switch step.ID {
		case "key":
			keyStep = step.Run
		case "restore":
			restore = step
		}
	}
	if !strings.HasPrefix(restore.Uses, "actions/cache/restore@") || restore.With["key"] != "${{ steps.key.outputs.key }}" {
		t.Errorf("compiler cache must use the restore-only action and the exact primary key, got %s %v", restore.Uses, restore.With)
	}
	wantRestoreKeys := "${{ inputs.restore-fallback == 'true' && steps.key.outputs.prefix || '' }}\n" +
		"${{ inputs.restore-fallback == 'true' && steps.key.outputs.legacy-prefix || '' }}\n"
	if action.Inputs["restore-fallback"]["default"] != "true" || restore.With["restore-keys"] != wantRestoreKeys {
		t.Errorf("compiler readers must restore by mode and Go version on an exact miss, got restore-keys: %v", restore.With["restore-keys"])
	}
	if action.Outputs["cache-hit"]["value"] != "${{ steps.restore.outputs.cache-hit }}" {
		t.Error("compiler cache-hit must report an exact match only")
	}
	var env struct {
		Inputs  map[string]map[string]string
		Outputs map[string]map[string]string
		Runs    struct{ Steps []workflowStep }
	}
	readYAML(t, ".github/actions/go-test-env/action.yml", &env)
	var compiler workflowStep
	for _, step := range env.Runs.Steps {
		if step.ID == "compiler" {
			compiler = step
		}
	}
	if compiler.Uses != "./.github/actions/go-build-cache" ||
		env.Inputs["restore-fallback"]["default"] != "true" ||
		compiler.With["restore-fallback"] != "${{ inputs.restore-fallback }}" ||
		env.Outputs["cache-hit"]["value"] != "${{ steps.compiler.outputs.cache-hit }}" {
		t.Error("Go test setup must forward the fallback policy and exact-hit result")
	}
	dir := t.TempDir()
	key := func(mode, version, sum, flags string) string {
		t.Helper()
		for file, contents := range map[string]string{"go.mod": "module example.org/test\n", "go.sum": sum, ".golangci.yml": "version: \"2\"\n", "justfile": "build:\n    go build ./...\n"} {
			if err := os.WriteFile(filepath.Join(dir, file), []byte(contents), 0600); err != nil {
				t.Fatal(err)
			}
		}
		out := filepath.Join(t.TempDir(), "key")
		cmd := exec.CommandContext(t.Context(), "bash", "-eo", "pipefail", "-c", `go() {
  case "$*" in
    'env GOVERSION') printf '%s\n' "$TEST_GO_VERSION" ;;
    'env GOOS') echo linux ;;
    'env GOARCH') echo amd64 ;;
    *) command go "$@" ;;
  esac
}
`+keyStep) // #nosec G204 -- the checked-in key calculation.
		cmd.Dir = dir
		cmd.Env = append(recipeEnv("GITHUB_OUTPUT=", "MODE=", "TEST_GO_VERSION="), "GITHUB_OUTPUT="+out, "MODE="+mode, "GOFLAGS="+flags, "TEST_GO_VERSION="+version)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cache key: %v: %s", err, b)
		}
		b, err := os.ReadFile(out) // #nosec G304 -- this test's output.
		if err != nil {
			t.Fatalf("missing key %q: %v", b, err)
		}
		keyLine, rest, _ := strings.Cut(strings.TrimPrefix(string(b), "legacy-prefix=go-compile-v1-plain-"+version+"-\n"), "\n")
		wantPrefix := "go-compile-v1-race-" + version + "-"
		if mode == "plain" {
			wantPrefix = "go-compile-v2-plain-linux-amd64-" + version + "-"
		}
		if strings.TrimSpace(rest) != "prefix="+wantPrefix || !strings.HasPrefix(keyLine, "key="+wantPrefix) {
			t.Errorf("fallback must share the exact key's mode and Go version, want prefix %q, got %q", wantPrefix, b)
		}
		return keyLine
	}
	base := key("race", "go1.27.5", "a", "-count=1")
	if base != key("race", "go1.27.5", "a", "-count=1") || base == key("plain", "go1.27.5", "a", "-count=1") ||
		base == key("race", "go1.27.6", "a", "-count=1") || base == key("race", "go1.27.5", "b", "-count=1") ||
		base == key("race", "go1.27.5", "a", "-count=1 -trimpath") {
		t.Error("the key must be stable and separate race, Go version, go.sum and compiler flags")
	}
}

func TestGoCacheBudgetReservesSpaceForRaceAndOtherJobs(t *testing.T) {
	t.Parallel()
	var wf workflowFile
	readYAML(t, ".github/workflows/go-test-cache.yml", &wf)
	var script string
	for _, step := range wf.Jobs["compile"].Steps {
		if step.ID == "budget" {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatal("missing compiler cache budget")
	}
	for _, tc := range []struct {
		mode, pages string
		save        bool
	}{
		{"plain", "", true},
		{"plain", "true\t4000000000\ntrue\t3000000000", false},
		{"plain", "true\t2800000000\nfalse\t4600000000", true},
		{"plain", "false\t8800000000", false},
		{"race", "true\t4000000000\nfalse\t3000000000", true},
		{"race", "false\t9000000000", false},
		{"race", "true\t4000000000\ntrue\t4000000000", false},
	} {
		dir := t.TempDir()
		cache := filepath.Join(dir, "go-compile")
		if err := os.Mkdir(cache, 0700); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(dir, "output")
		if err := os.WriteFile(out, nil, 0600); err != nil {
			t.Fatal(err)
		}
		// Feed the workflow two pages of sizes without network access. The
		// uncompressed tar stream stands in for a small non-empty archive.
		cmd := exec.CommandContext(t.Context(), "bash", "-c", `gh() { printf '%s\n' "$PAGES"; }
zstd() { cat; }
`+script) // #nosec G204 -- the checked-in budget calculation.
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PAGES=" + tc.pages, "MODE=" + tc.mode,
			"GITHUB_OUTPUT=" + out, "GITHUB_STEP_SUMMARY=" + out + ".summary", "GITHUB_REPOSITORY=example/test",
			"GOCACHE=" + cache, "RUNNER_TEMP=" + dir}
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("cache budget: %v: %s", err, b)
		} else if !tc.save && !strings.Contains(string(b), "::warning::") {
			t.Errorf("skipped %s save must warn, got %s", tc.mode, b)
		}
		b, err := os.ReadFile(out) // #nosec G304 -- this test's output.
		if err != nil || (strings.TrimSpace(string(b)) == "save=true") != tc.save {
			t.Errorf("%s with %q: got %q, %v, want save=%v", tc.mode, tc.pages, b, err, tc.save)
		}
	}
}

// Only the two prune jobs may delete caches. Both must run the same isolated shell step.
func TestGoCachePruneKeepsTheNewestArchiveOfEachMode(t *testing.T) {
	t.Parallel()
	var wf workflowFile
	readYAML(t, ".github/workflows/go-test-cache.yml", &wf)
	job := wf.Jobs["prune"]
	before, compile := wf.Jobs["prune-before"], wf.Jobs["compile"]
	if !reflect.DeepEqual(compile.Needs, []any{"prune-before"}) || !reflect.DeepEqual(before.Needs, []any{"keys"}) || wf.Jobs["keys"].If != compile.If {
		t.Error("main must identify current pnpm keys and prune before compiling")
	}
	if !reflect.DeepEqual(job.Needs, []any{"compile", "keys"}) || job.If != "" {
		t.Errorf("prune must follow a successful compile job, got needs %v, if %q", job.Needs, job.If)
	}
	if !reflect.DeepEqual(before.Steps, job.Steps) || before.If != "" {
		t.Error("both prune jobs must run the same steps after successful dependencies")
	}
	if len(wf.Permissions) != 0 {
		t.Errorf("the workflow must grant nothing by default, got %v", wf.Permissions)
	}
	for id, other := range wf.Jobs {
		if id == "prune" || id == "prune-before" {
			if other.Uses != "" || !reflect.DeepEqual(other.Permissions, map[string]string{"actions": "write"}) {
				t.Errorf("%s must run locally with actions: write alone", id)
			}
			continue
		}
		if id == "keys" && reflect.DeepEqual(other.Permissions, map[string]string{"contents": "read"}) {
			continue
		}
		if !reflect.DeepEqual(other.Permissions, map[string]string{"contents": "read", "actions": "read"}) {
			t.Errorf("job %s must stay read-only, got %v", id, other.Permissions)
		}
	}
	if len(job.Steps) != 1 || job.Steps[0].Uses != "" {
		t.Fatalf("prune must be one shell step with no action, got %v", job.Steps)
	}
	const main = "refs/heads/main"
	const pnpm = "node-cache-Linux-x64-pnpm-"
	current, stale := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for name, tc := range map[string]struct {
		caches [][4]string // created, id, ref, key
		want   string
		refuse string // an id whose deletion fails
	}{
		"nothing stored": {},
		"one of each":    {caches: [][4]string{{"2026-01-01", "1", main, "go-compile-v1-race-go1-a"}, {"2026-01-01", "2", main, "go-compile-v2-plain-linux-amd64-go1-a"}}},
		"older archives go, across formats and Go versions": {caches: [][4]string{
			{"2026-01-02", "2", main, "go-compile-v1-race-go1-b"},
			{"2026-01-04", "4", main, "go-compile-v2-plain-linux-amd64-go2-a"},
			{"2026-01-01", "1", main, "go-compile-v1-plain-go1-a"},
			{"2026-01-03", "3", main, "go-compile-v1-race-go2-a"},
		}, want: "2 1"},
		"only superseded main pnpm keys go": {caches: [][4]string{
			{"2026-01-01", "1", main, pnpm + current},
			{"2026-01-02", "2", main, pnpm + stale},
			{"2026-01-03", "3", "refs/pull/1/merge", pnpm + stale},
			{"2026-01-04", "4", main, "node-cache-Linux-x64-npm-" + stale},
			{"2026-01-05", "5", main, pnpm + "unknown"},
		}, want: "2"},
		"other caches and branches stay": {caches: [][4]string{
			{"2026-01-03", "3", main, "go-compile-v1-race-go1-c"},
			{"2026-01-02", "2", "refs/pull/1/merge", "go-compile-v1-race-go1-b"},
			{"2026-01-01", "1", "refs/pull/1/merge", "go-compile-v1-race-go1-a"},
			{"2026-01-02", "5", main, "node-cache-Linux-b"},
			{"2026-01-01", "4", main, "node-cache-Linux-a"},
			{"2026-01-02", "7", main, "go-compile-tools-linux-b"},
			{"2026-01-01", "6", main, "go-compile-tools-linux-a"},
			{"2026-01-02", "9", main, "x-go-compile-v1-race-go1-b"},
			{"2026-01-01", "8", main, "x-go-compile-v1-race-go1-a"},
		}},
		"an archive listed twice is still the newest": {caches: [][4]string{
			{"2026-01-03", "3", main, "go-compile-v1-race-go1-c"},
			{"2026-01-03", "3", main, "go-compile-v1-race-go1-c"},
			{"2026-01-01", "1", main, "go-compile-v1-race-go1-a"},
		}, want: "1"},
		"a refused deletion fails the job after trying the rest": {caches: [][4]string{
			{"2026-01-03", "3", main, "go-compile-v1-race-go1-c"},
			{"2026-01-02", "2", main, "go-compile-v1-race-go1-b"},
			{"2026-01-01", "1", main, "go-compile-v1-race-go1-a"},
		}, want: "1", refuse: "2"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			type cache struct {
				CreatedAt string `json:"created_at"`
				ID        int    `json:"id"`
				Ref       string `json:"ref"`
				Key       string `json:"key"`
			}
			page := struct {
				Caches []cache `json:"actions_caches"`
			}{Caches: []cache{}}
			for _, c := range tc.caches {
				id, err := strconv.Atoi(c[1])
				if err != nil {
					t.Fatal(err)
				}
				page.Caches = append(page.Caches, cache{c[0], id, c[2], c[3]})
			}
			data, err := json.Marshal(page)
			if err != nil {
				t.Fatal(err)
			}
			// The stand-in requires the exact listing request, applies the workflow's own filter
			// and records each deletion.
			cmd := exec.CommandContext(t.Context(), "bash", "-c", `gh() {
  if [[ "$1 $2 $3" == "api --method DELETE" ]]; then
    [[ "${4##*/}" != "$REFUSE" ]] || return 1
    printf '%s\n' "$4" >> "$DELETED"; return
  fi
  [[ "$1 $2 $3 $4" == "api --paginate repos/example/test/actions/caches?ref=refs/heads/main&per_page=100 --jq" ]] || { echo "unexpected request: $*" >&2; return 2; }
  jq -r "$5" <<< "$PAGE"
}
`+job.Steps[0].Run) // #nosec G204 -- the checked-in prune script.
			deleted := filepath.Join(dir, "deleted")
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "PAGE=" + string(data), "DELETED=" + deleted, "REFUSE=" + tc.refuse,
				"PNPM_HASHES=" + current + " " + strings.Repeat("c", 64) + " " + strings.Repeat("d", 64) + " " + strings.Repeat("e", 64),
				"GITHUB_REPOSITORY=example/test", "GITHUB_STEP_SUMMARY=" + filepath.Join(dir, "summary")}
			if b, err := cmd.CombinedOutput(); (err != nil) != (tc.refuse != "") {
				t.Fatalf("prune: %v: %s", err, b)
			}
			b, err := os.ReadFile(deleted) // #nosec G304 -- this test's output.
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			var got []string
			for path := range strings.FieldsSeq(string(b)) {
				got = append(got, strings.TrimPrefix(path, "repos/example/test/actions/caches/"))
			}
			if strings.Join(got, " ") != tc.want {
				t.Errorf("deleted %q, want %q", got, tc.want)
			}
		})
	}
}
