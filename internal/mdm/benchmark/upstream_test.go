package benchmark

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"strings"
	"testing"
	"testing/fstest"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
)

// canary stands for upstream text that may never cross the projection.
const canary = "EXCLUDED-UPSTREAM-TEXT"

const syntheticBaseline = "title: '" + canary + "'\nplatform:\n  os: macOS\n  version: 27.0\nprofile:\n  - section: " + canary + "\n    rules:\n      - os_first\n      - os_second-part\n  - section: Other\n    rules:\n      - audit_third\n"

func syntheticRule(id, platforms string) string {
	return "id: " + id + "\ntitle: " + canary + "\ndiscussion: |\n  " + canary + "\n" + platforms
}

// syntheticSource is a made-up upstream tree: no upstream text is in it.
func syntheticSource() (fstest.MapFS, Source) {
	files := map[string]string{
		"LICENSE.md":                           "licence",
		"README.md":                            "credits",
		"baseline.yaml":                        syntheticBaseline,
		"src/mscp/data/rules/os/os_first.yaml": syntheticRule("os_first", "platforms:\n  macOS:\n    enforcement_info:\n      check:\n        shell: "+canary+"\n"),
		"src/mscp/data/rules/os/os_second-part.yaml":   syntheticRule("os_second-part", "platforms:\n  macOS:\n    '27.0':\n      enforcement_info:\n        check:\n          shell: "+canary+"\n    enforcement_info:\n      fix:\n        shell: "+canary+"\n"),
		"src/mscp/data/rules/audit/audit_third.yaml":   syntheticRule("audit_third", "platforms:\n  iOS:\n    enforcement_info:\n      check: {}\n"),
		"src/mscp/data/rules/audit/not_selected.yaml":  "not: [closed",
		"src/mscp/data/rules/os/ignored/os_first.yaml": "id: os_first\n",
	}
	tree := fstest.MapFS{}
	for name, text := range files {
		tree[name] = &fstest.MapFile{Data: []byte(text)}
	}
	source := PinnedSource
	source.Baseline = FilePin{Path: "baseline.yaml", Blob: gitBlob([]byte(syntheticBaseline))}
	source.Licence.File = FilePin{Path: "LICENSE.md", Blob: gitBlob([]byte("licence"))}
	source.Credits = FilePin{Path: "README.md", Blob: gitBlob([]byte("credits"))}
	return tree, source
}

func sourceLimits(t *testing.T) adminapi.BenchmarkSourceLimits {
	t.Helper()
	limits, err := adminapi.BenchmarkSourceLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	return limits
}

func TestProjectTakesOnlyTheAllowedFacts(t *testing.T) {
	// The Git blob ID of a file holding "hello\n", as git hash-object prints it.
	if got := gitBlob([]byte("hello\n")); got != "ce013625030ba8dba906f756967f9e9ca394464a" {
		t.Fatalf("gitBlob = %s", got)
	}
	tree, source := syntheticSource()
	candidate, err := Project(tree, source, sourceLimits(t))
	if err != nil {
		t.Fatal(err)
	}
	if candidate.Baseline.ID != "baseline" || candidate.Baseline.OS != "macOS" || candidate.Baseline.Version != "27.0" ||
		strings.Join(candidate.Baseline.Rules, " ") != "os_first os_second-part audit_third" || len(candidate.Rules) != 3 {
		t.Fatalf("candidate = %+v", candidate)
	}
	first, second, third := candidate.Rules[0], candidate.Rules[1], candidate.Rules[2]
	if first.Path != "src/mscp/data/rules/os/os_first.yaml" || first.Blob != gitBlob(tree[first.Path].Data) || first.CheckID == nil || *first.CheckID != "os_first" {
		t.Fatalf("first = %+v", first)
	}
	// A version-specific or another platform's check is not the locator the
	// design allows.
	if second.CheckID != nil || third.CheckID != nil {
		t.Fatalf("second = %+v, third = %+v", second, third)
	}
	raw, err := json.Marshal(candidate)
	if err != nil || bytes.Contains(raw, []byte(canary)) {
		t.Fatalf("candidate did not encode cleanly without excluded text: %v", err)
	}
}

func TestProjectRefusesTheWholeSourceAndEchoesNothing(t *testing.T) {
	const first = "src/mscp/data/rules/os/os_first.yaml"
	set := func(name, text string) func(fstest.MapFS, *Source, *adminapi.BenchmarkSourceLimits) {
		return func(tree fstest.MapFS, _ *Source, _ *adminapi.BenchmarkSourceLimits) {
			tree[name] = &fstest.MapFile{Data: []byte(text)}
		}
	}
	// baseline replaces the baseline and repins it, so the shape is what fails.
	baseline := func(text string) func(fstest.MapFS, *Source, *adminapi.BenchmarkSourceLimits) {
		return func(tree fstest.MapFS, source *Source, _ *adminapi.BenchmarkSourceLimits) {
			tree["baseline.yaml"] = &fstest.MapFile{Data: []byte(text)}
			source.Baseline.Blob = gitBlob([]byte(text))
		}
	}
	for name, test := range map[string]struct {
		change func(fstest.MapFS, *Source, *adminapi.BenchmarkSourceLimits)
		code   string
	}{
		"a changed baseline":   {set("baseline.yaml", syntheticBaseline+"#"+canary), RefusedSourceMismatch},
		"a changed licence":    {set("LICENSE.md", canary), RefusedSourceMismatch},
		"changed credits":      {set("README.md", canary), RefusedSourceMismatch},
		"no rule directories":  {func(tree fstest.MapFS, _ *Source, _ *adminapi.BenchmarkSourceLimits) { deleteUnder(tree, "src/") }, RefusedSourceUnavailable},
		"a missing rule file":  {func(tree fstest.MapFS, _ *Source, _ *adminapi.BenchmarkSourceLimits) { delete(tree, first) }, RefusedRuleMissing},
		"a rule in two places": {set("src/mscp/data/rules/audit/os_first.yaml", "id: os_first\n"), RefusedRuleDuplicate},
		"another id":           {set(first, syntheticRule("os_other", "")), RefusedRuleMoved},
		"a duplicated key":     {set(first, "id: os_first\nid: os_first\n"), RefusedSourceShape},
		"a nested duplicate":   {set(first, "id: os_first\nplatforms:\n  macOS: {}\n  macOS: {}\n"), RefusedSourceShape},
		"an alias":             {set(first, "id: os_first\nplatforms: &a\n  macOS: 1\nother: *a\n"), RefusedSourceShape},
		"two documents":        {set(first, "id: os_first\n---\nid: os_first\n"), RefusedSourceShape},
		"not a mapping":        {set(first, "- "+canary+"\n"), RefusedSourceShape},
		"platforms not a map":  {set(first, "id: os_first\nplatforms: "+canary+"\n"), RefusedSourceShape},
		"not YAML":             {set(first, "\t: ["+canary), RefusedSourceShape},
		"no profile":           {baseline("platform:\n  os: macOS\n  version: 27.0\n"), RefusedSourceShape},
		"no platform":          {baseline("profile: []\n"), RefusedSourceShape},
		"a section with none":  {baseline("platform:\n  os: macOS\n  version: 27.0\nprofile:\n  - section: " + canary + "\n"), RefusedSourceShape},
		"a hostile id":         {baseline("platform:\n  os: macOS\n  version: 27.0\nprofile:\n  - rules:\n      - ../" + canary + "\n"), RefusedRuleIdentifier},
		"too many rules":       {func(_ fstest.MapFS, _ *Source, limits *adminapi.BenchmarkSourceLimits) { limits.Rules = 2 }, RefusedSourceBound},
		"too long an id":       {func(_ fstest.MapFS, _ *Source, limits *adminapi.BenchmarkSourceLimits) { limits.RuleIDChars = 7 }, RefusedRuleIdentifier},
		"too large a file":     {func(_ fstest.MapFS, _ *Source, limits *adminapi.BenchmarkSourceLimits) { limits.FileBytes = 20 }, RefusedSourceBound},
		"too deep":             {func(_ fstest.MapFS, _ *Source, limits *adminapi.BenchmarkSourceLimits) { limits.NestingDepth = 2 }, RefusedSourceBound},
		"too many nodes":       {func(_ fstest.MapFS, _ *Source, limits *adminapi.BenchmarkSourceLimits) { limits.YAMLNodes = 5 }, RefusedSourceBound},
		"too many directories": {func(_ fstest.MapFS, _ *Source, limits *adminapi.BenchmarkSourceLimits) { limits.RuleDirectories = 1 }, RefusedSourceBound},
	} {
		t.Run(name, func(t *testing.T) {
			tree, source := syntheticSource()
			limits := sourceLimits(t)
			test.change(tree, &source, &limits)
			candidate, err := Project(tree, source, limits)
			if refusalCode(t, err) != test.code {
				t.Fatalf("Project = %v, want %s", err, test.code)
			}
			if len(candidate.Rules) != 0 || candidate.Format != "" || strings.Contains(err.Error(), canary) {
				t.Fatalf("a refusal carried a result or source text: %+v %v", candidate, err)
			}
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("%v is not a refusal", err)
			}
		})
	}
}

type ruleProbeFS struct {
	fstest.MapFS
	fault error
}

func (tree ruleProbeFS) Stat(name string) (fs.FileInfo, error) {
	if name == "src/mscp/data/rules/audit/os_first.yaml" {
		return nil, tree.fault
	}
	return tree.MapFS.Stat(name)
}

func TestProjectDistinguishesMissingRuleFromProbeFailure(t *testing.T) {
	tree, source := syntheticSource()
	limits := sourceLimits(t)
	candidate, err := Project(ruleProbeFS{tree, fs.ErrNotExist}, source, limits)
	if err != nil || len(candidate.Rules) != 3 {
		t.Fatalf("an absent alternative prevented projection: %+v, %v", candidate, err)
	}
	candidate, err = Project(ruleProbeFS{tree, errors.New(canary)}, source, limits)
	if code := refusalCode(t, err); code != RefusedSourceUnavailable {
		t.Fatalf("probe failure = %s, want %s", code, RefusedSourceUnavailable)
	}
	if candidate.Format != "" || len(candidate.Rules) != 0 || strings.Contains(err.Error(), canary) {
		t.Fatal("a probe failure emitted a candidate or source text")
	}
}

func deleteUnder(tree fstest.MapFS, prefix string) {
	maps.DeleteFunc(tree, func(name string, _ *fstest.MapFile) bool { return strings.HasPrefix(name, prefix) })
}
