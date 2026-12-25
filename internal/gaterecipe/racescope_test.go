package gaterecipe

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// recipeEnv is this process's environment for a nested `just`, without the named prefixes and
// without GOFLAGS. These tests also run inside `just test-go`, whose exported GOFLAGS already
// carries -tags; the justfile refuses a caller's -tags, so an inherited value fails every recipe.
func recipeEnv(drop ...string) []string {
	var env []string
next:
	for _, kv := range os.Environ() {
		for _, prefix := range append([]string{"GOFLAGS="}, drop...) {
			if strings.HasPrefix(kv, prefix) {
				continue next
			}
		}
		env = append(env, kv)
	}
	return env
}

// runRaceScope feeds changed paths to the real `just race-scope` and returns what it printed.
func runRaceScope(t *testing.T, paths string) string {
	t.Helper()
	cmd := exec.Command("just", "--justfile", filepath.Join(repoRoot, "justfile"), "--working-directory", repoRoot, "race-scope") // #nosec G204 -- fixed program and arguments.
	cmd.Env = recipeEnv()
	cmd.Stdin = strings.NewReader(paths)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("just race-scope: %v\n%s", err, stderr.String())
	}
	return strings.TrimSpace(out.String())
}

// The race suite may be narrowed only when nothing that feeds a Go package changed. Anything
// unknown, empty or Go-shaped keeps every shard.
func TestRaceScopeKeepsEveryShardUnlessOnlyOtherFilesChanged(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, paths, want string
	}{
		{"documentation only", "docs/operator-guide.md\nREADME.md\n", "readers"},
		{"console sources and a workflow", "web/src/app/router.tsx\n.github/workflows/ci.yml\n", "readers"},
		{"the justfile", "justfile\n", "readers"},
		{"no trailing newline", "docs/a.md", "readers"},
		{"a Go file", "internal/mdm/service.go\n", "full"},
		{"a Go file outside the usual trees", "docs/example.go\n", "full"},
		{"a non-Go file inside a package tree", "internal/gaterecipe/go-package-seconds.tsv\n", "full"},
		{"a command", "cmd/brewmdmd/main.go\n", "full"},
		{"a tool's data", "tools/schemadigest/testdata/x.json\n", "full"},
		{"the schema beside a document", "README.md\ndb/schema/000000000000_common.sql\n", "full"},
		{"module requirements", "go.mod\n", "full"},
		{"module sums", "go.sum\n", "full"},
		{"sqlc configuration", "sqlc.yaml\n", "full"},
		{"the caller could not list the change", "UNKNOWN\n", "full"},
		{"an unknown marker beside real paths", "docs/a.md\nUNKNOWN\n", "full"},
		{"nothing listed", "", "full"},
		{"only blank lines", "\n\n", "full"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := runRaceScope(t, tc.paths); got != tc.want {
				t.Errorf("race-scope printed %q for %q, want %q", got, tc.paths, tc.want)
			}
		})
	}
}

func repoReaders(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "internal/gaterecipe/race-repo-readers.txt")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	var packages []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			packages = append(packages, line)
		}
	}
	return packages
}

// stubReadersGo answers `go list` with the packages in STUB_LIST and records `go test`.
const stubReadersGo = `#!/usr/bin/env bash
if [ "$1" = list ]; then printf '%s\n' $STUB_LIST; exit 0; fi
if [ "$1" = test ]; then
    # One file per process: the schema processes run side by side and one selector is long.
    echo "CGO_ENABLED=${CGO_ENABLED:-unset} $*" > "$STUB_LOG.$$"
    case "$2" in */internal/schema)
        # A process stays up until its peer has started, or for 5 s when nothing runs beside it.
        echo start >> "$STUB_EVENTS"
        for ((attempt=0; attempt<50 && $(grep -c start "$STUB_EVENTS") < STUB_PEERS; attempt++)); do sleep 0.1; done
        if [ -n "${STUB_SCHEMA_SLEEP:-}" ]; then sleep "$STUB_SCHEMA_SLEEP"; fi
        echo end >> "$STUB_EVENTS"
        case "${STUB_FAIL_RUN:-} $*" in "1 "*" -run "*) exit 1 ;; esac
    esac
fi
exit 0
`

func runRepoReaders(t *testing.T, listed []string, env ...string) (string, []string, error) {
	t.Helper()
	return runRepoReadersArgs(t, listed, nil, env...)
}

func runRepoReadersArgs(t *testing.T, listed, args []string, env ...string) (string, []string, error) {
	t.Helper()
	stubDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(stubDir, "go"), []byte(stubReadersGo), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	log := filepath.Join(stubDir, "tests.log")
	cmdArgs := append([]string{"--justfile", filepath.Join(repoRoot, "justfile"), "--working-directory", repoRoot, "--no-deps", "test-go-repo-readers"}, args...)
	cmd := exec.Command("just", cmdArgs...) // #nosec G204 -- fixed program and arguments.
	cmd.Env = append(recipeEnv("PATH=", "STUB_", "GATE_TEST_P=", "GATE_SCHEMA_P="), "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+log, "STUB_EVENTS="+filepath.Join(stubDir, "events"), "STUB_PEERS=1", "STUB_LIST="+strings.Join(listed, " "))
	cmd.Env = append(cmd.Env, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	logs, _ := filepath.Glob(log + ".*")
	var calls []string
	for _, name := range logs {
		raw, readErr := os.ReadFile(name) // #nosec G304 -- stub-owned test temp file.
		if readErr != nil {
			t.Fatal(readErr)
		}
		calls = append(calls, strings.TrimSpace(string(raw)))
	}
	return out.String(), calls, err
}

func TestRepoReadersRunsExactlyTheListedPackagesWithTheRaceDetector(t *testing.T) {
	t.Parallel()
	packages := repoReaders(t)
	if len(packages) == 0 {
		t.Fatal("race-repo-readers.txt lists no package")
	}
	output, calls, err := runRepoReaders(t, append([]string{"example.invalid/unrelated"}, packages...))
	if err != nil {
		t.Fatalf("recipe failed: %v\n%s", err, output)
	}
	var ordinary, schema []string
	for _, call := range calls {
		if c, ok := strings.CutPrefix(call, "CGO_ENABLED=1 test "+schemaPkg+" "); ok {
			schema = append(schema, "test "+schemaPkg+" "+c)
		} else if c, ok := strings.CutPrefix(call, "CGO_ENABLED=1 test -race -timeout=30m -p 4 "); ok {
			ordinary = append(ordinary, strings.Fields(c)...)
		} else {
			t.Fatalf("unexpected repository-reader invocation: %q", call)
		}
	}
	completeSchemaSelectors(t, schema, "30m")
	if !equalSets(append(ordinary, schemaPkg), packages) {
		t.Errorf("packages = %v plus the schema shards; want exactly %v", ordinary, packages)
	}
}

// The readers job has a fixed budget and runs all of internal/schema, so its processes run side by
// side, never more of them at once than GATE_TEST_P containers.
func TestRepoReadersRunTheSchemaProcessesSideBySide(t *testing.T) {
	t.Parallel()
	events := filepath.Join(t.TempDir(), "events")
	output, _, err := runRepoReaders(t, repoReaders(t), "GATE_TEST_P=2", "STUB_EVENTS="+events, "STUB_PEERS=2")
	if err != nil {
		t.Fatalf("recipe failed: %v\n%s", err, output)
	}
	raw, err := os.ReadFile(events) // #nosec G304 -- stub-owned test temp file.
	if err != nil {
		t.Fatal(err)
	}
	active, most, started := 0, 0, 0
	for _, event := range strings.Fields(string(raw)) {
		if event == "start" {
			started++
			active++
		} else {
			active--
		}
		most = max(most, active)
	}
	if started != schemaParts(t) || most != 2 {
		t.Errorf("%d schema processes started, at most %d at once; want %d, two at once", started, most, schemaParts(t))
	}
}

// GATE_SCHEMA_P caps internal/schema process concurrency independently of GATE_TEST_P so the
// nightly job can run two ordinary reader packages at once while keeping schema parts serial.
func TestRepoReadersCanCapSchemaConcurrencySeparately(t *testing.T) {
	t.Parallel()
	events := filepath.Join(t.TempDir(), "events")
	packages := repoReaders(t)
	output, calls, err := runRepoReaders(t, packages, "GATE_TEST_P=2", "GATE_SCHEMA_P=1", "STUB_EVENTS="+events, "STUB_SCHEMA_SLEEP=0.25")
	if err != nil {
		t.Fatalf("recipe failed: %v\n%s", err, output)
	}
	var ordinary, schema []string
	for _, call := range calls {
		if c, ok := strings.CutPrefix(call, "CGO_ENABLED=1 test "+schemaPkg+" -race -timeout=30m -p 2 "); ok {
			schema = append(schema, "test "+schemaPkg+" -race -timeout=30m -p 4 "+c)
		} else if c, ok := strings.CutPrefix(call, "CGO_ENABLED=1 test -race -timeout=30m -p 2 "); ok {
			ordinary = append(ordinary, strings.Fields(c)...)
		} else {
			t.Fatalf("unexpected repository-reader invocation: %q", call)
		}
	}
	completeSchemaSelectors(t, schema, "30m")
	if !equalSets(append(ordinary, schemaPkg), packages) {
		t.Errorf("packages = %v plus the schema shards; want exactly %v", ordinary, packages)
	}
	raw, err := os.ReadFile(events) // #nosec G304 -- stub-owned test temp file.
	if err != nil {
		t.Fatal(err)
	}
	active, most, started := 0, 0, 0
	for _, event := range strings.Fields(string(raw)) {
		if event == "start" {
			started++
			active++
		} else {
			active--
		}
		most = max(most, active)
	}
	if started != schemaParts(t) || most != 1 {
		t.Errorf("%d schema processes started, at most %d at once; want %d, one at a time", started, most, schemaParts(t))
	}
}

// One failed schema process fails the readers, and the others still report.
func TestRepoReadersReportEverySchemaProcess(t *testing.T) {
	t.Parallel()
	output, calls, err := runRepoReaders(t, repoReaders(t), "STUB_FAIL_RUN=1")
	if err == nil {
		t.Fatalf("a failed schema process did not fail the recipe\n%s", output)
	}
	var schema []string
	for _, call := range calls {
		if c, ok := strings.CutPrefix(call, "CGO_ENABLED=1 test "+schemaPkg+" "); ok {
			schema = append(schema, "test "+schemaPkg+" "+c)
		}
	}
	completeSchemaSelectors(t, schema, "30m")
}

func TestRepoReadersSchemaShardsUseTheSelectedWorkingDirectory(t *testing.T) {
	t.Parallel()
	f := newSchemaFixture(t)
	f.put(t, "internal/gaterecipe/race-repo-readers.txt", schemaPkg+"\n")
	run := runScopeRecipe(t, f, "test-go-repo-readers")
	if run.err != nil {
		t.Fatalf("recipe failed: %v\n%s", run.err, run.output)
	}
	run.wantSchemaShardsIn(t, f.dir, "30m")
}

func TestRepoReadersRefusesAStaleList(t *testing.T) {
	t.Parallel()
	packages := repoReaders(t)
	output, calls, err := runRepoReaders(t, packages[1:])
	if err == nil {
		t.Fatalf("recipe passed although %s is not a package of the module\n%s", packages[0], output)
	}
	if len(calls) != 0 {
		t.Errorf("go test ran with a stale list: %v", calls)
	}
	if !strings.Contains(output, packages[0]) {
		t.Errorf("the failure does not name the stale entry %s\n%s", packages[0], output)
	}
}

// Every listed package must be a real package of this module with tests of its own.
func TestRepoReadersListNamesRealTestPackages(t *testing.T) {
	t.Parallel()
	const module = "github.com/m7kni/brewmdm-control-plane/"
	for _, pkg := range repoReaders(t) {
		rel, ok := strings.CutPrefix(pkg, module)
		if !ok {
			t.Errorf("%s is not under %s", pkg, module)
			continue
		}
		matches, err := filepath.Glob(filepath.Join(repoRoot, rel, "*_test.go"))
		if err != nil || len(matches) == 0 {
			t.Errorf("%s has no test file", pkg)
		}
	}
}

// The workflow must fail closed: the shards run unless the fast job's scope said targeted, on any
// event, even when that job failed; the repository readers now run in the nightly.
// The split nightly scopes (ordinary, httpapi, and sharded schema) must together cover every
// package in race-repo-readers.txt and every schema part once, with zero overlap.
func TestRepoReadersSplitScopesCoverEveryListedPackage(t *testing.T) {
	t.Parallel()
	packages := repoReaders(t)
	if len(packages) == 0 {
		t.Fatal("race-repo-readers.txt lists no package")
	}

	outOrd, callsOrd, err := runRepoReadersArgs(t, packages, []string{"ordinary"}, "GATE_TEST_P=2")
	if err != nil {
		t.Fatalf("ordinary scope failed: %v\n%s", err, outOrd)
	}
	if len(callsOrd) != 1 {
		t.Fatalf("ordinary scope ran %d go invocations, want 1: %v", len(callsOrd), callsOrd)
	}
	ordSuffix, ok := strings.CutPrefix(callsOrd[0], "CGO_ENABLED=1 test -race -timeout=30m -p 2 ")
	if !ok {
		t.Fatalf("ordinary invocation = %q, want -race -timeout=30m -p 2", callsOrd[0])
	}
	ordinary := strings.Fields(ordSuffix)

	outHTTP, callsHTTP, err := runRepoReadersArgs(t, packages, []string{"httpapi"}, "GATE_TEST_P=1")
	if err != nil {
		t.Fatalf("httpapi scope failed: %v\n%s", err, outHTTP)
	}
	if len(callsHTTP) != 1 || callsHTTP[0] != "CGO_ENABLED=1 test -race -timeout=30m -p 1 "+httpapiPkg {
		t.Fatalf("httpapi invocations = %v, want single isolated %s run with -p 1", callsHTTP, httpapiPkg)
	}

	const schemaShards = 4
	var schemaCalls []string
	maxPerShard := (schemaParts(t) + schemaShards - 1) / schemaShards
	for idx := 1; idx <= schemaShards; idx++ {
		shardArg := string(rune('0'+idx)) + "/4"
		events := filepath.Join(t.TempDir(), "events")
		outSchema, callsSchema, err := runRepoReadersArgs(t, packages, []string{"schema", shardArg}, "GATE_SCHEMA_P=1", "STUB_EVENTS="+events, "STUB_SCHEMA_SLEEP=0.1")
		if err != nil {
			t.Fatalf("schema shard %s failed: %v\n%s", shardArg, err, outSchema)
		}
		if len(callsSchema) == 0 || len(callsSchema) > maxPerShard {
			t.Fatalf("schema shard %s ran %d parts, want 1..%d: %v", shardArg, len(callsSchema), maxPerShard, callsSchema)
		}
		for _, call := range callsSchema {
			c, ok := strings.CutPrefix(call, "CGO_ENABLED=1 test "+schemaPkg+" ")
			if !ok {
				t.Fatalf("schema shard %s ran non-schema invocation: %q", shardArg, call)
			}
			schemaCalls = append(schemaCalls, "test "+schemaPkg+" "+c)
		}
	}
	completeSchemaSelectors(t, schemaCalls, "30m")

	allCovered := append(append(ordinary, httpapiPkg), schemaPkg)
	if len(duplicates(allCovered)) > 0 {
		t.Errorf("duplicate packages across split scopes: %v", duplicates(allCovered))
	}
	if !equalSets(allCovered, packages) {
		t.Errorf("split scopes cover %v, want exactly %v", allCovered, packages)
	}

	for _, bad := range [][]string{{"unknown"}, {"ordinary", "1/2"}, {"schema", "5/4"}} {
		if _, calls, err := runRepoReadersArgs(t, packages, bad); err == nil || len(calls) != 0 {
			t.Errorf("args %v: err=%v, calls=%v; want failure before running go test", bad, err, calls)
		}
	}
}

func TestCIRunsEveryRaceShardUnlessTheScopeIsTargeted(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/ci.yml")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs map[string]struct {
			Needs   any
			If      string
			Outputs map[string]string
			Steps   []struct{ Run string }
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	scope, shards := workflow.Jobs["go-test-scope"], workflow.Jobs["go-test-race"]
	if scope.Outputs["mode"] == "" {
		t.Fatal("go-test-scope must publish a mode output")
	}
	if shards.Needs != "go-test-scope" || !strings.Contains(shards.If, "!cancelled()") || !strings.Contains(shards.If, "needs.go-test-scope.outputs.mode != 'targeted'") {
		t.Errorf("go-test-race must need go-test-scope and run unless the mode is targeted, even when that job failed: needs %v, if %q", shards.Needs, shards.If)
	}
	if strings.Contains(shards.If, "pull_request") {
		t.Errorf("go-test-race must be able to run on a pull request whose scope is full: if %q", shards.If)
	}
	if _, ok := workflow.Jobs["go-test-race-readers"]; ok {
		t.Error("ci.yml still has go-test-race-readers: the fast set selects the readers and the nightly runs them all")
	}
	var nightly struct {
		Jobs map[string]struct {
			Steps []struct{ Run string }
		}
	}
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/nightly-full.yml")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal(raw, &nightly); err != nil {
		t.Fatalf("parse nightly: %v", err)
	}
	hasRun := func(jobID, want string) bool {
		for _, step := range nightly.Jobs[jobID].Steps {
			if strings.Join(strings.Fields(step.Run), " ") == want {
				return true
			}
		}
		return false
	}
	if !hasRun("go-repo-readers", "just test-go-repo-readers ordinary </dev/null") {
		t.Error("the nightly's go-repo-readers job must run just test-go-repo-readers ordinary")
	}
	if !hasRun("go-httpapi", "just test-go-repo-readers httpapi </dev/null") {
		t.Error("the nightly's go-httpapi job must run just test-go-repo-readers httpapi")
	}
	if !hasRun("go-schema", `just test-go-repo-readers schema "$SHARD_INDEX/$SHARD_COUNT" </dev/null`) {
		t.Error("the nightly's go-schema job must run just test-go-repo-readers schema")
	}
}
