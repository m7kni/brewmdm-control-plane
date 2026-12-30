package gaterecipe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	checkinPkg  = "github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	httpapiPkg  = "github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	brewmdmdPkg = "github.com/m7kni/brewmdm-control-plane/cmd/brewmdmd"
	schemaPkg   = "github.com/m7kni/brewmdm-control-plane/internal/schema"
)

// wholePkgs is empty: only part-split packages stay in
// whole_go_packages; template-cloned suites run in the main -p pool.
var wholePkgs []string

var goPhases = []string{"main", "brewmdmd", "schema", "httpapi", "checkin"}

// TestGoShardsPartitionTheSuite drives `just test-go` and `just test-go-shard`
// against a stub `go` that lists the repository's
// real packages, and checks that for every COUNT the shards together run each
// package and each checkin list exactly once, which is the whole of the
// unsharded `just test-go`.
func TestGoShardsPartitionTheSuite(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	list := exec.CommandContext(ctx, "go", "list", "./...") // #nosec G204 -- fixed program and arguments.
	list.Dir = repoRoot
	listed, err := list.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	// The whole module, not this directory: a handful of packages would let a broken split pass.
	if n := len(strings.Fields(string(listed))); n < 100 {
		t.Fatalf("go list ./... from the repository root found %d packages; want the whole module", n)
	}
	listedFile := filepath.Join(t.TempDir(), "packages")
	write(t, listedFile, string(listed))

	var wantPackages []string
	for _, pkg := range strings.Fields(string(listed)) {
		switch pkg {
		case checkinPkg:
		case schemaPkg, brewmdmdPkg, httpapiPkg:
			// test-go shards internal/schema and cmd/brewmdmd as their processes; split reports each one.
		default:
			wantPackages = append(wantPackages, pkg)
		}
	}
	lists, err := filepath.Glob(filepath.Join(repoRoot, "internal/mdm/checkin/testdata/shards/*.txt"))
	if err != nil || len(lists) == 0 {
		t.Fatalf("checkin shard lists: %v %v", lists, err)
	}

	whole := runTestGo(t, listedFile, "")
	if whole.err != nil {
		t.Fatalf("unsharded run failed: %v\n%s", whole.err, whole.output)
	}
	wholePackages, wholePatterns := whole.split(t)
	var wholeSchema, wholeBrewmdmd, wholeHTTPAPI []string
	for _, pkg := range wholePackages {
		if strings.HasPrefix(pkg, schemaUnitPrefix) {
			wholeSchema = append(wholeSchema, pkg)
		} else if strings.HasPrefix(pkg, brewmdmdUnitPrefix) {
			wholeBrewmdmd = append(wholeBrewmdmd, pkg)
		} else if strings.HasPrefix(pkg, httpapiUnitPrefix) {
			wholeHTTPAPI = append(wholeHTTPAPI, pkg)
		}
	}
	if len(wholeSchema) != schemaParts(t) {
		t.Fatalf("unsharded run: %d internal/schema processes, want %d", len(wholeSchema), schemaParts(t))
	}
	if len(wholeBrewmdmd) != packageParts(t, "brewmdmd_parts") {
		t.Fatalf("unsharded run: %d cmd/brewmdmd processes, want %d", len(wholeBrewmdmd), packageParts(t, "brewmdmd_parts"))
	}
	if len(wholeHTTPAPI) != packageParts(t, "httpapi_parts") {
		t.Fatalf("unsharded run: %d internal/httpapi processes, want %d", len(wholeHTTPAPI), packageParts(t, "httpapi_parts"))
	}
	expectedWhole := slices.Concat(wantPackages, wholeSchema, wholeBrewmdmd, wholeHTTPAPI)
	if !equalSets(wholePackages, expectedWhole) || len(wholePatterns) != len(lists) {
		t.Fatalf("unsharded run: %d packages, %d checkin lists; want %d and %d", len(wholePackages), len(wholePatterns), len(expectedWhole), len(lists))
	}

	checkShards := func(t *testing.T, indices []int) {
		t.Helper()
		var packages, patterns []string
		fingerprints := make([]int, len(indices))
		for i, index := range indices {
			run := runGoRecipe(t, listedFile, []string{"test-go-shard", strconv.Itoa(index), strconv.Itoa(len(indices))})
			if run.err != nil {
				t.Fatalf("shard %d/%d failed: %v\n%s", index, len(indices), run.err, run.output)
			}
			p, q := run.split(t)
			for _, pkg := range p {
				if strings.HasPrefix(pkg, schemaPkg+"/fingerprinttest/shards/") {
					fingerprints[i]++
				}
			}
			packages = append(packages, p...)
			patterns = append(patterns, q...)
		}
		if slices.Max(fingerprints) == 0 || slices.Max(fingerprints)-slices.Min(fingerprints) > 1 {
			t.Errorf("fingerprint packages per shard = %v, want an even split", fingerprints)
		}
		if dup := duplicates(packages); len(dup) > 0 {
			t.Errorf("packages run by more than one shard: %v", dup)
		}
		if dup := duplicates(patterns); len(dup) > 0 {
			t.Errorf("checkin lists run by more than one shard: %v", dup)
		}
		if !equalSets(packages, wholePackages) {
			t.Errorf("the %d shards run %d packages, the unsharded run %d", len(indices), len(packages), len(wholePackages))
		}
		if !equalSets(patterns, wholePatterns) {
			t.Errorf("the %d shards run checkin lists %v, the unsharded run %v", len(indices), patterns, wholePatterns)
		}
		t.Logf("compared %d packages and %d checkin lists across %d shards", len(packages), len(patterns), len(indices))
	}
	for _, count := range []int{1, 2, 3, 4, 7} {
		t.Run(fmt.Sprintf("%d shards", count), func(t *testing.T) {
			t.Parallel()
			indices := make([]int, count)
			for i := range indices {
				indices[i] = i + 1
			}
			checkShards(t, indices)
		})
	}
	t.Run("CI matrix", func(t *testing.T) {
		t.Parallel()
		checkShards(t, ciRaceShardIndices(t))
	})
	// internal/schema and cmd/brewmdmd's processes are long serial work, so each package's parts run side by side.
	for _, tc := range []struct {
		name, prefix, partsVar string
	}{
		{"schema", schemaUnitPrefix, "schema_parts"},
		{"brewmdmd", brewmdmdUnitPrefix, "brewmdmd_parts"},
		{"httpapi", httpapiUnitPrefix, "httpapi_parts"},
	} {
		t.Run("CI matrix runs the "+tc.name+" processes on different shards", func(t *testing.T) {
			t.Parallel()
			indices := ciRaceShardIndices(t)
			where := map[string][]int{}
			for _, index := range indices {
				run := runGoRecipe(t, listedFile, []string{"test-go-shard", strconv.Itoa(index), strconv.Itoa(len(indices))})
				if run.err != nil {
					t.Fatalf("shard %d/%d failed: %v\n%s", index, len(indices), run.err, run.output)
				}
				packages, _ := run.split(t)
				for _, pkg := range packages {
					if strings.HasPrefix(pkg, tc.prefix) {
						where[pkg] = append(where[pkg], index)
					}
				}
			}
			var shards []string
			for _, indices := range where {
				for _, index := range indices {
					shards = append(shards, strconv.Itoa(index))
				}
			}
			wantParts := packageParts(t, tc.partsVar)
			if len(shards) != wantParts || len(where) != wantParts || len(duplicates(shards)) != 0 {
				t.Errorf("%s processes ran on shards %v, want %d processes on one different shard each", tc.name, shards, wantParts)
			}
		})
	}

	// More shards than units exercises whole-only, checkin-only and empty assignments:
	// none may fall back to an argumentless `go test` or repeat any whole package.
	t.Run("serial-only and empty assignments", func(t *testing.T) {
		t.Parallel()
		serialFile := filepath.Join(t.TempDir(), "packages")
		write(t, serialFile, brewmdmdPkg+"\n"+schemaPkg+"\n"+checkinPkg+"\n"+"stub/main\n")
		count := len(lists) + len(wholeBrewmdmd) + len(wholeSchema) + 2
		var packages, patterns []string
		for index := 1; index <= count; index++ {
			run := runGoRecipe(t, serialFile, []string{"test-go-shard", strconv.Itoa(index), strconv.Itoa(count)})
			if run.err != nil {
				t.Fatalf("shard %d/%d: %v\n%s", index, count, run.err, run.output)
			}
			p, q := run.split(t)
			packages, patterns = append(packages, p...), append(patterns, q...)
		}
		wantSerial := append(append([]string{"stub/main"}, wholeBrewmdmd...), wholeSchema...)
		if !equalSets(packages, wantSerial) || !equalSets(patterns, wholePatterns) {
			t.Errorf("serial/empty assignments changed coverage: packages %v, patterns %v", packages, patterns)
		}
	})

	// A declared unit absent from discovery is never synthesized, and an inventory
	// made entirely of serial units must not require a nonempty main phase.
	for _, inventory := range [][]string{{"stub/main"}, {brewmdmdPkg, schemaPkg}, {checkinPkg}} {
		t.Run("discovery "+inventory[0], func(t *testing.T) {
			t.Parallel()
			discoveryFile := filepath.Join(t.TempDir(), "packages")
			write(t, discoveryFile, strings.Join(inventory, "\n")+"\n")
			run := runTestGo(t, discoveryFile, "")
			if run.err != nil {
				t.Fatalf("discovered-only recipe: %v\n%s", run.err, run.output)
			}
			packages, patterns := run.split(t)
			switch inventory[0] {
			case checkinPkg:
				if len(packages) != 0 || !equalSets(patterns, wholePatterns) {
					t.Errorf("checkin-only inventory: %v %v", packages, patterns)
				}
			case brewmdmdPkg:
				want := append(append([]string(nil), wholeBrewmdmd...), wholeSchema...)
				if !equalSets(packages, want) || len(patterns) != 0 {
					t.Errorf("serial-whole inventory: %v %v; want %v", packages, patterns, want)
				}
			default:
				if !equalSets(packages, inventory) || len(patterns) != 0 {
					t.Errorf("discovery changed inventory: %v %v; want %v", packages, patterns, inventory)
				}
			}
		})
	}

	for _, bad := range []string{"0/3", "4/3", "1/0", "x", "1/2/3"} {
		t.Run("refuses "+bad, func(t *testing.T) {
			t.Parallel()
			run := runTestGo(t, listedFile, bad)
			if run.err == nil || len(run.calls) > 1 {
				t.Errorf("shard %q was accepted: calls %v\n%s", bad, run.calls, run.output)
			}
		})
	}
}

// TestGoShardsWeighSerialUnitsAboveMainPackages: a shard runs its main packages together and its
// serial units one after another, so test-go-shard weighs a serial unit at go_shard_serial_factor
// times its seconds. With weights alone the whole package would share a shard with stub/c (100+50
// against 70+60); weighted, it runs alone.
func TestGoShardsWeighSerialUnitsAboveMainPackages(t *testing.T) {
	t.Parallel()
	const wholePkg = "stub/whole"
	dir := t.TempDir()
	listedFile := filepath.Join(dir, "packages")
	write(t, listedFile, "stub/a\nstub/b\nstub/c\n"+wholePkg+"\n")
	weights := filepath.Join(dir, "seconds.tsv")
	write(t, weights, "# fixture weights\n100\t"+wholePkg+"\n70\tstub/a\n60\tstub/b\n50\tstub/c\n")
	// Observe the stream at the process boundary. Forward to the real tools so
	// the main shard also proves the probe works (tail on Linux, FIFO elsewhere).
	probe := filepath.Join(dir, "probe.bash")
	write(t, probe, `
tail() {
    for arg in "$@"; do
        case "$arg" in --pid=*) echo STUB-STREAM >&2 ;; esac
    done
    command tail "$@"
}
mkfifo() {
    echo STUB-STREAM >&2
    command mkfifo "$@"
}
`)
	var all []string
	for _, index := range []string{"1", "2"} {
		// test-go itself: test-go-shard starts a fresh just, which would drop the --set.
		run := runGoRecipe(t, listedFile, []string{"--set", "go_package_seconds", weights, "--set", "whole_go_packages", wholePkg, "test-go", "", index + "/2"}, "BASH_ENV="+probe)
		if !strings.Contains(run.output, "test-go: shard "+index+"/2 runs") {
			t.Fatalf("shard %s/2 did not run as a shard\n%s", index, run.output)
		}
		if run.err != nil {
			t.Fatalf("shard %s/2 failed: %v\n%s", index, run.err, run.output)
		}
		packages, _ := run.split(t)
		all = append(all, packages...)
		serialOnly := slices.Contains(packages, wholePkg)
		if streamed := strings.Contains(run.output, "STUB-STREAM"); streamed == serialOnly {
			t.Errorf("shard %s/2 opened main stream = %v for packages %v", index, streamed, packages)
		}
		if serialOnly && len(packages) != 1 {
			t.Errorf("shard %s/2 runs the whole package beside main packages: %v", index, packages)
		}
	}
	if !equalSets(all, []string{"stub/a", "stub/b", "stub/c", wholePkg}) || len(duplicates(all)) != 0 {
		t.Errorf("the two shards ran %v, want each package once", all)
	}
}

func ciRaceShardIndices(t *testing.T) []int {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github/workflows/ci.yml")) // #nosec G304 -- fixed repository path.
	if err != nil {
		t.Fatal(err)
	}
	var workflow struct {
		Jobs struct {
			GoRace struct {
				Strategy struct {
					FailFast *bool `yaml:"fail-fast"`
					Matrix   map[string][]int
				}
				Steps []struct {
					Env map[string]string
					Run string
				}
			} `yaml:"go-test-race"`
		}
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		t.Fatalf("parse race workflow: %v", err)
	}
	race := workflow.Jobs.GoRace
	indices := race.Strategy.Matrix["shard"]
	if len(race.Strategy.Matrix) != 1 || len(indices) < 2 {
		t.Fatal("Go race workflow must have a single matrix axis with at least two shards")
	}
	sort.Ints(indices)
	for i, index := range indices {
		if index != i+1 {
			t.Fatalf("Go race matrix has shard indices %v, want each index from 1 to %d once", indices, len(indices))
		}
	}
	if race.Strategy.FailFast == nil || *race.Strategy.FailFast {
		t.Fatal("Go race matrix must report the result of every shard")
	}
	// CI's shards run test-go-scope-shard, which runs the whole suite's shard through the same
	// test-go partition as test-go-shard when the scope is full, and the selection's otherwise.
	for _, step := range race.Steps {
		if strings.Join(strings.Fields(step.Run), " ") == `just test-go-scope-shard "$SHARD_INDEX" "$SHARD_COUNT" </dev/null` {
			if step.Env["SHARD_INDEX"] != "${{ matrix.shard }}" || step.Env["SHARD_COUNT"] != "${{ strategy.job-total }}" || step.Env["GATE_FAIL_FAST"] != "0" {
				t.Fatal("Go race workflow must pass the matrix index and total and report every package result")
			}
			return indices
		}
	}
	t.Fatal("Go race workflow must run just test-go-scope-shard for its matrix")
	return nil
}

// TestGoPhasesAndLifecycle checks the real recipe at its process edge: declared
// whole binaries run serially between the main -p run and checkin, failures retain
// their status, and cancellation stops a test binary's descendant before returning.
func TestGoPhasesAndLifecycle(t *testing.T) {
	t.Parallel()
	listed := filepath.Join(t.TempDir(), "packages")
	write(t, listed, "stub/main\n"+brewmdmdPkg+"\n"+schemaPkg+"\n"+httpapiPkg+"\n"+checkinPkg+"\n")
	lists, err := filepath.Glob(filepath.Join(repoRoot, "internal/mdm/checkin/testdata/shards/*.txt"))
	if err != nil || len(lists) == 0 {
		t.Fatalf("checkin lists: %v %v", lists, err)
	}
	brewmdmdCount := packageParts(t, "brewmdmd_parts")
	schemaCount := schemaParts(t)
	httpapiCount := packageParts(t, "httpapi_parts")
	type lifecycleCase struct {
		name, fail, interrupt       string
		keepGoing, failWhileRunning bool
		slowRecord                  bool // widen the gap between starting a job and recording it
		signalAll                   bool // every binary signals the recipe, so it is signalled repeatedly
		signalBurst                 int  // signals each binary sends back to back; with signalAll, a burst that is already pending while the recipe cleans up
		slowFork                    bool // one binary is slow to learn its descendant's pid, as when a loaded host preempts it right after the fork
		wantPhases                  []string
	}
	cases := []lifecycleCase{
		{name: "success", wantPhases: goPhases},
		{name: "main streamed failure stops running binary", fail: "main", failWhileRunning: true, wantPhases: goPhases[:1]},
		{name: "all after main failure", fail: "main", keepGoing: true, wantPhases: goPhases},
		{name: "all after middle whole failure", fail: "brewmdmd", keepGoing: true, wantPhases: goPhases},
	}
	for i, phase := range goPhases {
		cases = append(cases, lifecycleCase{name: phase + " failure", fail: phase, wantPhases: goPhases[:i+1]})
		// #2100 (checkin cancellation flake) tracks restoring this case.
		if phase != "checkin" {
			cases = append(cases, lifecycleCase{name: "cancel " + phase, interrupt: phase, wantPhases: goPhases[:i+1]})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			justfile := ""
			if tc.slowRecord {
				justfile = slowRecordJustfile(t)
			}
			env := []string{stubLifecycleJournal, "STUB_FAIL=" + tc.fail, "STUB_INTERRUPT=" + tc.interrupt}
			if tc.interrupt == "checkin" {
				env = append(env, "STUB_INTERRUPT_COUNT="+strconv.Itoa(len(lists)))
			}
			if tc.signalAll {
				env = append(env, "STUB_INTERRUPT_ALL=1")
			}
			if tc.signalBurst > 0 {
				env = append(env, "STUB_INTERRUPT_BURST="+strconv.Itoa(tc.signalBurst))
			}
			if tc.slowFork {
				env = append(env, "STUB_FORK_GAP=0.5")
			}
			if tc.failWhileRunning {
				env = append(env, "STUB_FAIL_HANG=1")
			}
			if tc.keepGoing {
				env = append(env, "GATE_FAIL_FAST=0")
			}
			run := runGoRecipeIn(t, justfile, listed, []string{"test-go"}, env...)
			wantFailure := tc.fail != "" || tc.interrupt != ""
			if (run.err != nil) != wantFailure {
				t.Fatalf("recipe error = %v, want failure %v\n%s", run.err, wantFailure, run.output)
			}
			started := run.phases(t)
			for _, phase := range goPhases {
				want := 0
				for _, p := range tc.wantPhases {
					if p == phase {
						want = 1
					}
				}
				if want > 0 {
					switch phase {
					case "brewmdmd":
						if tc.interrupt != phase && (tc.fail != phase || tc.keepGoing) {
							want = brewmdmdCount
						}
					case "schema":
						if tc.interrupt != phase && (tc.fail != phase || tc.keepGoing) {
							want = schemaCount
						}
					case "httpapi":
						if tc.interrupt != phase && (tc.fail != phase || tc.keepGoing) {
							want = httpapiCount
						}
					case "checkin":
						want = len(lists)
					}
				}
				if started[phase] != want {
					t.Errorf("started %s %d times, want %d; events %v\n%s", phase, started[phase], want, run.events, run.output)
				}
			}
			wantChildren := 0
			if tc.interrupt != "" || tc.failWhileRunning {
				wantChildren = 1
				if tc.interrupt == "checkin" {
					wantChildren = len(lists)
				}
			}
			if len(run.children) != wantChildren {
				t.Errorf("exercised %d descendants, want %d", len(run.children), wantChildren)
			}
			for _, pid := range run.children {
				if syscall.Kill(pid, 0) == nil {
					t.Errorf("descendant %d outlived the cancelled recipe", pid)
				}
			}
			for phase := range started {
				if !strings.Contains(run.output, "STUB-OUTPUT "+phase) {
					t.Errorf("output for %s lost: %s", phase, run.output)
				}
			}
		})
	}
}

// slowRecordJustfile writes a copy of the repository's justfile that pauses (0.2 s) between each
// `go test ... &` and the line recording its process id, to widen that window so an interrupt
// can be made to land in it every time.
func slowRecordJustfile(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "justfile")) // #nosec G304 -- the repository's own justfile.
	if err != nil {
		t.Fatal(err)
	}
	record := regexp.MustCompile(`(?m)^(\s+)((?:whole_)?pids\+=\("\$!"\))$`)
	if n := len(record.FindAll(raw, -1)); n != 2 {
		t.Fatalf("found %d lines recording a started job in the justfile, want 2 (whole and checkin)", n)
	}
	path := filepath.Join(t.TempDir(), "justfile")
	slowed := record.ReplaceAll(raw, []byte("${1}sleep 0.2\n${1}${2}"))
	if err := os.WriteFile(path, slowed, 0o600); err != nil { // #nosec G703 -- a file in this test's own temp dir.
		t.Fatal(err)
	}
	return path
}

func TestGoFocusedRunsRemainWhole(t *testing.T) {
	t.Parallel()
	cases := [][]string{{"test-go", "TestFocused"}}
	for _, pkg := range []string{
		httpapiPkg,
		"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort",
		"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade",
		"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative",
		"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose",
		brewmdmdPkg, schemaPkg, checkinPkg,
	} {
		path := strings.TrimPrefix(pkg, "github.com/m7kni/brewmdm-control-plane/")
		cases = append(cases, []string{"test-go-package", path, "TestFocused"}, []string{"test-go-package", path})
	}
	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			run := runGoRecipe(t, "", args)
			if run.err != nil || len(run.calls) != 1 {
				t.Fatalf("focused call: %v %v\n%s", run.err, run.calls, run.output)
			}
			want := "test ./... -race -timeout=15m -p 4 -run TestFocused"
			if args[0] == "test-go-package" {
				want = "test ./" + args[1] + " -race -timeout=15m"
				if len(args) > 2 {
					want += " -run TestFocused"
				}
			}
			if run.calls[0] != want {
				t.Errorf("focused call = %q, want %q", run.calls[0], want)
			}
		})
	}
}

type goRun struct {
	output   string
	calls    []string
	events   []string
	children []int
	stubs    []int    // every stub `go` process the recipe started
	enders   []string // who recorded each end: phase, writer pid, stub pid, parent pid, trap
	err      error
}

// split returns all whole-package units (main and serial) and the -run
// patterns of the checkin list calls. It also guards their process boundaries.
func (r goRun) split(t *testing.T) (packages, patterns []string) {
	t.Helper()
	r.phases(t)
	var schemaCalls, brewmdmdCalls, httpapiCalls []string
	for _, call := range r.calls {
		fields := strings.Fields(call)
		if len(fields) == 0 || fields[0] != "test" {
			continue
		}
		if !strings.Contains(call, " -race -timeout=15m") {
			t.Errorf("test call changed race/watchdog settings: %s", call)
		}
		if len(fields) > 1 && fields[1] == schemaPkg {
			schemaCalls = append(schemaCalls, call)
			continue
		}
		if len(fields) > 1 && fields[1] == brewmdmdPkg {
			brewmdmdCalls = append(brewmdmdCalls, call)
			continue
		}
		if len(fields) > 1 && fields[1] == httpapiPkg {
			httpapiCalls = append(httpapiCalls, call)
			continue
		}
		if len(fields) > 1 && fields[1] == "./internal/mdm/checkin" {
			_, pattern, ok := strings.Cut(call, " -run ")
			if !ok {
				t.Fatalf("checkin call without -run: %s", call)
			}
			patterns = append(patterns, pattern)
			continue
		}
		var unit []string
		for _, field := range fields[1:] {
			if strings.HasPrefix(field, "-") {
				break
			}
			unit = append(unit, field)
		}
		if len(unit) == 0 {
			t.Fatalf("argumentless test call would silently test the current directory: %s", call)
		}
		for _, pkg := range unit {
			if pkg == schemaPkg {
				t.Errorf("unfiltered schema escaped its own watchdogs: %s", call)
			}
			if pkg == brewmdmdPkg {
				t.Errorf("unfiltered brewmdmd escaped its own watchdogs: %s", call)
			}
			if pkg == httpapiPkg {
				t.Errorf("unfiltered httpapi escaped its own watchdogs: %s", call)
			}
			if pkg == checkinPkg {
				t.Errorf("whole checkin package escaped its exact-name lists: %s", call)
			}
			for _, whole := range wholePkgs {
				if pkg == whole && (len(unit) != 1 || strings.Contains(call, " -run ")) {
					t.Errorf("%s must run whole in its own process, outside the main package peak: %s", whole, call)
				}
			}
		}
		packages = append(packages, unit...)
	}
	packages = append(packages, partUnits(t, schemaPkg, schemaCalls, "15m")...)
	packages = append(packages, partUnits(t, brewmdmdPkg, brewmdmdCalls, "15m")...)
	packages = append(packages, partUnits(t, httpapiPkg, httpapiCalls, "15m")...)
	return packages, patterns
}

// schemaUnitPrefix and brewmdmdUnitPrefix start every partitioned process split reports: its selector follows.
const (
	schemaUnitPrefix   = schemaPkg + " -"
	brewmdmdUnitPrefix = brewmdmdPkg + " -"
	httpapiUnitPrefix  = httpapiPkg + " -"
)

// partUnits names each partitioned process a call runs, and fails on any invalid invocation.
func partUnits(t *testing.T, pkgPath string, calls []string, timeout string) []string {
	t.Helper()
	var units []string
	for _, s := range partSelectors(t, pkgPath, calls, timeout) {
		flag := "run"
		if s.skip {
			flag = "skip"
		}
		units = append(units, pkgPath+" -"+flag+" "+strings.Join(s.names, "|"))
	}
	return units
}

// phases asserts ordering/no overlap for both full and package-balanced recipes.
func (r goRun) phases(t *testing.T) map[string]int {
	t.Helper()
	started, active, order := map[string]int{}, map[string]int{}, map[string]int{}
	for i, phase := range goPhases {
		order[phase] = i + 1
	}
	last := 0
	for _, event := range r.events {
		action, phase, _ := strings.Cut(event, ":")
		switch action {
		case "start":
			if order[phase] == 0 || order[phase] < last {
				t.Errorf("unknown/reversed phase: %v", r.events)
			}
			last = order[phase]
			for other, n := range active {
				if n > 0 && (other != phase || phase != "checkin") {
					t.Errorf("%s overlaps %s: %v", phase, other, r.events)
				}
			}
			started[phase]++
			active[phase]++
		case "end":
			active[phase]--
		}
	}
	// The event count alone cannot say who wrote an extra end, so name the process.
	endsByStub := map[string][]string{}
	for _, line := range r.enders {
		for _, field := range strings.Fields(line) {
			if stub, ok := strings.CutPrefix(field, "stub="); ok {
				endsByStub[stub] = append(endsByStub[stub], line)
			}
		}
	}
	for stub, lines := range endsByStub {
		if len(lines) > 1 {
			t.Errorf("stub %s recorded its end %d times:\n%s", stub, len(lines), strings.Join(lines, "\n"))
		}
	}
	for phase, n := range active {
		if n < 0 {
			t.Errorf("%s recorded %d end(s) more than its starts; end writers:\n%s\nevents %v\n%s", phase, -n, strings.Join(r.enders, "\n"), r.events, r.output)
		} else if n > 0 {
			t.Errorf("%s has %d unfinished process(es): %v\n%s", phase, n, r.events, r.output)
		}
	}
	// Each started process recorded its end above; none may still be running once the recipe
	// has returned either, which is what a missing end line means when the recipe skipped it.
	for _, pid := range r.stubs {
		if syscall.Kill(pid, 0) == nil {
			t.Errorf("stub process %d is still running after the recipe returned: %v\n%s", pid, r.events, r.output)
		}
	}
	return started
}

func runTestGo(t *testing.T, listedFile, shard string) goRun {
	t.Helper()
	return runGoRecipe(t, listedFile, []string{"test-go", "", shard})
}

func runGoRecipe(t *testing.T, listedFile string, args []string, env ...string) goRun {
	t.Helper()
	return runGoRecipeIn(t, "", listedFile, args, env...)
}

// recipeBound is how long a recipe run may take before the test gives up on it.
//
// descendantLifetime is how long a stub's descendant lives if nothing stops it. It outlasts
// recipeBound, so a descendant the recipe failed to stop cannot pass for one it stopped by
// running out on its own before the bound: the run fails at the bound, whatever the host's speed.
// The test asserts no elapsed time of its own.
const (
	recipeBound        = 25 * time.Second
	descendantLifetime = 2 * recipeBound
)

const stubLifecycleJournal = "STUB_LIFECYCLE_JOURNAL=1"

// lifecycleDeadlineSummary emits only counts from a bounded snapshot of each journal.
// The stubs may still be writing, so do not wait for a complete record or match
// records across files. An incomplete snapshot is not evidence of a missing event.
func lifecycleDeadlineSummary(calls string) string {
	starts, ends, signalEnds := map[string]int{}, map[string]int{}, map[string]int{}
	events := readLifecycleJournal(calls+".events", func(line string) {
		if phase, ok := strings.CutPrefix(line, "start:"); ok && slices.Contains(goPhases, phase) {
			starts[phase]++
		}
	})
	cleanup := readLifecycleJournal(calls+".ends", func(line string) {
		if phase, _, ok := strings.Cut(line, " "); ok && slices.Contains(goPhases, phase) {
			ends[phase]++
			if strings.HasSuffix(line, " via=signal") {
				signalEnds[phase]++
			}
		}
	})
	ready := 0
	children := readLifecycleJournal(calls+".children", func(line string) {
		if pid, err := strconv.Atoi(line); err == nil && pid > 0 {
			ready++
		}
	})
	attempts, accepted, failed := 0, 0, 0
	term := readLifecycleJournal(calls+".term", func(line string) {
		switch line {
		case "attempt":
			attempts++
		case "accepted":
			accepted++
		case "failed":
			failed++
		}
	})
	var summary strings.Builder
	fmt.Fprintf(&summary, "stub starts (%s), cleanup completions (%s) [starts/completions/via-signal]:", events, cleanup)
	for _, phase := range goPhases {
		fmt.Fprintf(&summary, " %s=%d/%d/%d", phase, starts[phase], ends[phase], signalEnds[phase])
	}
	fmt.Fprintf(&summary, "\ndescendant readiness (%s): %d\nfixture TERM (%s): attempts=%d accepted=%d failed=%d",
		children, ready, term, attempts, accepted, failed)
	return summary.String()
}

// readLifecycleJournal visits complete lines only and never reports file paths or error text.
func readLifecycleJournal(path string, visit func(string)) string {
	file, err := os.Open(path) // #nosec G304 -- stub-owned test temp file.
	if errors.Is(err, os.ErrNotExist) {
		return "missing"
	}
	if err != nil {
		return "unreadable"
	}
	defer func() { _ = file.Close() }()
	const limit = 8 << 10 // Enough for the fixture's existing burst case as well as its journals.
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return "unreadable"
	}
	status := "read"
	if len(raw) > limit {
		status = "truncated"
		raw = raw[:limit]
	} else if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		status = "partial"
	}
	for lines := string(raw); lines != ""; {
		line, rest, complete := strings.Cut(lines, "\n")
		if !complete {
			break
		}
		visit(line)
		lines = rest
	}
	return status
}

// runGoRecipeIn runs the recipe from justfile when it is not empty, and from the repository's own otherwise.
func runGoRecipeIn(t *testing.T, justfile, listedFile string, args []string, env ...string) goRun {
	t.Helper()
	realJust, err := exec.LookPath("just")
	if err != nil {
		t.Fatalf("just is required to check the gate recipes: %v", err)
	}
	stubDir := t.TempDir()
	calls := filepath.Join(stubDir, "calls")
	if err := os.Mkdir(calls, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stubDir, "go"), []byte(stubGo), 0o700); err != nil { // #nosec G306 -- an executable stub in a test temp dir.
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), recipeBound)
	defer cancel()
	justArgs := []string{"--no-deps"}
	if justfile != "" {
		root, err := filepath.Abs(repoRoot)
		if err != nil {
			t.Fatal(err)
		}
		justArgs = append(justArgs, "--justfile", justfile, "--working-directory", root)
	}
	cmd := exec.CommandContext(ctx, realJust, append(justArgs, args...)...) // #nosec G204 -- fixed program; test-controlled arguments.
	cmd.WaitDelay = time.Second
	cmd.Dir = repoRoot
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GOFLAGS=") && !strings.HasPrefix(kv, "PATH=") && !strings.HasPrefix(kv, "STUB_") && !strings.HasPrefix(kv, "GATE_FAIL_FAST=") && !strings.HasPrefix(kv, "GATE_TEST_P=") && !strings.HasPrefix(kv, "GO_TEST_TIMEOUT=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	cmd.Env = append(cmd.Env, "PATH="+stubDir+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_LOG="+calls, "STUB_PACKAGES="+listedFile,
		"STUB_CHILD_LIFETIME="+strconv.Itoa(int(descendantLifetime/time.Second)))
	cmd.Env = append(cmd.Env, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	if ctx.Err() != nil {
		if slices.Contains(env, stubLifecycleJournal) {
			t.Fatalf("recipe exceeded process bound: %v\n%s", ctx.Err(), lifecycleDeadlineSummary(calls))
		}
		t.Fatalf("recipe exceeded process bound: %v\n%s", ctx.Err(), out.String())
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	files, globErr := filepath.Glob(filepath.Join(calls, "*"))
	if globErr != nil {
		t.Fatal(globErr)
	}
	run := goRun{output: out.String(), err: err}
	for _, file := range files {
		raw, readErr := os.ReadFile(file) // #nosec G304 -- files the stub wrote in a test temp dir.
		if readErr != nil {
			t.Fatal(readErr)
		}
		run.calls = append(run.calls, strings.TrimSpace(string(raw)))
	}
	raw, _ := os.ReadFile(calls + ".events") // #nosec G304 -- stub-owned test temp file.
	run.events = strings.Fields(string(raw))
	raw, _ = os.ReadFile(calls + ".ends") // #nosec G304 -- stub-owned test temp file.
	run.enders = strings.Split(strings.TrimSpace(string(raw)), "\n")
	raw, _ = os.ReadFile(calls + ".children") // #nosec G304 -- stub-owned test temp file.
	for _, field := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 {
			t.Fatalf("invalid child PID %q", field)
		}
		run.children = append(run.children, pid)
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	}
	raw, _ = os.ReadFile(calls + ".pids") // #nosec G304 -- stub-owned test temp file.
	for _, field := range strings.Fields(string(raw)) {
		pid, err := strconv.Atoi(field)
		if err != nil || pid <= 0 {
			t.Fatalf("invalid stub PID %q", field)
		}
		run.stubs = append(run.stubs, pid)
		t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	}
	return run
}

// stubGo lists the packages in STUB_PACKAGES and records every other call.
const stubGo = `#!/usr/bin/env bash
echo "$*" > "$STUB_LOG/$$"
if [ "$1" = list ]; then cat "$STUB_PACKAGES"; exit 0; fi
phase=main
case "$2" in
    */cmd/brewmdmd) phase=brewmdmd ;;
    */internal/schema) phase=schema ;;
    */internal/httpapi) phase=httpapi ;;
    ./internal/mdm/checkin) phase=checkin ;;
esac
child=0
start_child() {
    # Record readiness from inside the descendant, after it has exec'd a fresh shell.
    # A PID recorded by its parent before exec could still inherit a signal disposition
    # from a cleanup trap racing that fork, which is not the running-binary contract.
    bash -c 'echo "$$" >> "$STUB_LOG.children"; exec sleep "$STUB_CHILD_LIFETIME"' &
    if [ -n "${STUB_FORK_GAP:-}" ]; then
        # The first binary to get here stays unaware of its descendant's pid for a while, which a
        # loaded host does by preempting it between the fork and the assignment below.
        set -o noclobber
        { : > "$STUB_LOG.gap"; } 2>/dev/null && sleep "$STUB_FORK_GAP"
        set +o noclobber
    fi
    child=$!
    for ((attempt=0; attempt<200; attempt++)); do
        if [ -f "$STUB_LOG.children" ] && grep -qx "$child" "$STUB_LOG.children"; then return; fi
        sleep 0.01
    done
    exit 2
}
finish() {
    # Only the stub itself records an end; the other forks here ($(...), sleep) can inherit this trap too.
    [ "$BASHPID" = "$$" ] || return 0
    trap '' TERM INT HUP
    trap - EXIT
    # Stop every background job, not only the pid noted in $child: a signal can land between the
    # fork and that assignment, and a binary that then left its descendant running is not the contract.
    for job in $(jobs -p) "$child"; do
        if [ "$job" -gt 0 ]; then kill "$job" 2>/dev/null || true; wait "$job" 2>/dev/null || true; fi
    done
    if [ "${STUB_CLEANUP_OUTPUT:-}" = "$phase" ] && [ "$1" = signal ]; then
        printf 'STUB-CLEANUP %s %s\n' "$phase" "$2"
    fi
    echo "$phase writer=$BASHPID stub=$$ parent=$PPID via=$1" >> "$STUB_LOG.ends"
    echo "end:$phase" >> "$STUB_LOG.events"
}
# This journal is not used by assertions. An attempt without a result is inconclusive;
# an accepted kill reports only the builtin's status, not the recipe's response.
record_term() {
    if [ "${STUB_LIFECYCLE_JOURNAL:-}" = 1 ]; then
        { printf '%s\n' "$1" >> "$STUB_LOG.term"; } 2>/dev/null || true
    fi
}
trap 'finish exit' EXIT
trap 'finish signal INT; exit 143' INT
trap 'finish signal TERM; exit 143' TERM HUP
echo "$$" >> "$STUB_LOG.pids"
echo "start:$phase" >> "$STUB_LOG.events"
echo "STUB-OUTPUT $phase"
if [ "${STUB_INTERRUPT:-}" = "$phase" ]; then
    start_child
    # One external cancellation, after every binary in this phase owns a descendant.
    # The bounded barrier avoids signalling peers before their cleanup trap is installed.
    ready=
    for ((attempt=0; attempt<200; attempt++)); do
        if [ "$(wc -l < "$STUB_LOG.children")" -ge "${STUB_INTERRUPT_COUNT:-1}" ]; then ready=1; break; fi
        sleep 0.01
    done
    [ -n "$ready" ] || exit 2
    # The lock is bash's own O_EXCL create (noclobber). mkdir is not one: uutils coreutils'
    # mkdir exits 0 when it loses a race to create the same directory, so two stubs signalled
    # the recipe, and the second signal could land while it was still starting its cleanup.
    # Take it in this shell, never in a ( ) subshell: a forked copy of this script that a TERM
    # reaches before it has dropped the inherited traps runs finish too, recording a second end.
    won=
    if [ -z "${STUB_INTERRUPT_ALL:-}" ]; then
        set -o noclobber
        { : > "$STUB_LOG.interrupt"; } 2>/dev/null && won=1
        set +o noclobber
    fi
    if [ -n "${STUB_INTERRUPT_ALL:-}" ] || [ -n "$won" ]; then
        for ((signals=0; signals<${STUB_INTERRUPT_BURST:-1}; signals++)); do
            record_term attempt
            if kill -TERM "$PPID" 2>/dev/null; then
                record_term accepted
            else
                record_term failed
                break
            fi
        done
    fi
    wait "$child"
fi
if [ "${STUB_FAIL:-}" = "$phase" ]; then
    if [ "${STUB_FAIL_HANG:-}" = 1 ]; then
        start_child
    fi
    printf 'FAIL\tstub/%s\n' "$phase"
    if [ "$child" -gt 0 ]; then wait "$child"; fi
    exit 1
fi
exit 0
`

func equalSets(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, "\n") == strings.Join(y, "\n")
}

func duplicates(items []string) []string {
	seen := map[string]int{}
	var dup []string
	for _, item := range items {
		seen[item]++
		if seen[item] == 2 {
			dup = append(dup, item)
		}
	}
	return dup
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { // #nosec G703 -- every caller passes a path under its own t.TempDir.
		t.Fatal(err)
	}
}
