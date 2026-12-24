package benchmark

import (
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
)

// TestProjectBoundsTheDirectoryWorkload is a deterministic work-count fixture,
// not a timing benchmark. Put every rule in the last directory so each lookup
// must check every directory, even after a match, to detect duplicates.
func TestProjectBoundsTheDirectoryWorkload(t *testing.T) {
	limits := sourceLimits(t)
	directories := limits.RuleDirectories
	// The fixture needs a positive page size and room for one excess entry.
	if directories < 2 || directories >= math.MaxInt32 {
		t.Fatalf("rule directory limit %d cannot exercise the paged fixture", directories)
		return
	}
	directoryCount := int(directories)
	t.Run("at the bounds", func(t *testing.T) {
		checkout, source := sourceWorkload(limits.Rules, limits.RuleDirectories)
		checkout.pageSize = directoryCount - 1
		candidate, err := Project(checkout, source, limits)
		if err != nil || uint64(len(candidate.Rules)) != limits.Rules {
			t.Fatalf("Project returned %d rules: %v", len(candidate.Rules), err)
		}
		for i, rule := range candidate.Rules {
			id := fmt.Sprintf("os_rule_%04d", i)
			path := fmt.Sprintf("%s/group_%04d/%s.yaml", upstreamRuleRoot, limits.RuleDirectories-1, id)
			if rule.ID != id || rule.Path != path || rule.Blob != gitBlob(checkout.files[path].Data) || rule.CheckID != nil {
				t.Fatalf("rule %d = %+v", i, rule)
			}
		}
		checkout.requireFileWork(t, limits.Rules*limits.RuleDirectories, limits.Rules)
		checkout.requireBoundedListing(t, directoryCount+1, 2, 1)
	})
	t.Run("one excess directory", func(t *testing.T) {
		checkout, source := sourceWorkload(1, limits.RuleDirectories+1)
		candidate, err := Project(checkout, source, limits)
		if refusalCode(t, err) != RefusedSourceBound || candidate.Format != "" || len(candidate.Rules) != 0 {
			t.Fatalf("Project returned a candidate or the wrong refusal: %v", err)
		}
		checkout.requireFileWork(t, 0, 0)
		checkout.requireBoundedListing(t, directoryCount+1)
	})
}

func sourceWorkload(rules, directories uint64) (*workloadFS, Source) {
	files, source := syntheticSource()
	deleteUnder(files, upstreamRuleRoot+"/")
	for i := range directories {
		name := fmt.Sprintf("%s/group_%04d/placeholder", upstreamRuleRoot, i)
		files[name] = &fstest.MapFile{}
	}
	var baseline strings.Builder
	baseline.WriteString("platform:\n  os: macOS\n  version: 27.0\nprofile:\n  - rules:\n")
	for i := range rules {
		id := fmt.Sprintf("os_rule_%04d", i)
		fmt.Fprintf(&baseline, "      - %s\n", id)
		name := fmt.Sprintf("%s/group_%04d/%s.yaml", upstreamRuleRoot, directories-1, id)
		files[name] = &fstest.MapFile{Data: []byte("id: " + id + "\n")}
	}
	raw := []byte(baseline.String())
	files[source.Baseline.Path] = &fstest.MapFile{Data: raw}
	source.Baseline.Blob = gitBlob(raw)
	return &workloadFS{files: files}, source
}

type workloadFS struct {
	files     fstest.MapFS
	listReads []int
	pageSize  int
	stats     uint64
	ruleOpens uint64
	pinOpens  int
}

func (checkout *workloadFS) Open(name string) (fs.File, error) {
	file, err := checkout.files.Open(name)
	if err != nil {
		return nil, err
	}
	if name == upstreamRuleRoot {
		return &workloadDirectory{ReadDirFile: file.(fs.ReadDirFile), checkout: checkout}, nil
	}
	if strings.HasPrefix(name, upstreamRuleRoot+"/") {
		checkout.ruleOpens++
	} else {
		checkout.pinOpens++
	}
	return file, nil
}

func (checkout *workloadFS) Stat(name string) (fs.FileInfo, error) {
	checkout.stats++
	// A missing file needs no backing filesystem scan in this fixture.
	if checkout.files[name] == nil {
		return nil, fs.ErrNotExist
	}
	return checkout.files.Stat(name)
}

func (checkout *workloadFS) requireFileWork(t *testing.T, stats, ruleOpens uint64) {
	t.Helper()
	if checkout.stats != stats || checkout.ruleOpens != ruleOpens || checkout.pinOpens != 3 {
		t.Fatalf("rule probes = %d, want %d; rule opens = %d, want %d; pin opens = %d, want 3", checkout.stats, stats, checkout.ruleOpens, ruleOpens, checkout.pinOpens)
	}
}

func (checkout *workloadFS) requireBoundedListing(t *testing.T, want ...int) {
	t.Helper()
	if !slices.Equal(checkout.listReads, want) {
		t.Fatalf("directory read sizes = %v, want %v", checkout.listReads, want)
	}
}

type workloadDirectory struct {
	fs.ReadDirFile
	checkout *workloadFS
}

func (directory *workloadDirectory) ReadDir(n int) ([]fs.DirEntry, error) {
	directory.checkout.listReads = append(directory.checkout.listReads, n)
	if size := directory.checkout.pageSize; size > 0 && n > size {
		n = size
	}
	return directory.ReadDirFile.ReadDir(n)
}
