package obs_test

import (
	"io/fs"
	"maps"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestMonitoringGuideNamesEveryInstrument(t *testing.T) {
	guideBytes, err := os.ReadFile("../../docs/monitoring.md")
	if err != nil {
		t.Fatal(err)
	}
	guide := string(guideBytes)
	constructor := regexp.MustCompile(`\.(Int64Counter|Float64Counter|Int64UpDownCounter|Int64Histogram|Float64Histogram|Int64Gauge|Float64Gauge|Int64ObservableCounter|Int64ObservableUpDownCounter|Int64ObservableGauge|Float64ObservableGauge)\(\s*"([^"]+)"`)
	var sites int
	missing := make(map[string]bool)
	for _, dir := range []string{"../../internal", "../../cmd"} {
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := root.Close(); err != nil {
				t.Error(err)
			}
		})
		err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			source, err := root.ReadFile(path)
			if err != nil {
				return err
			}
			for _, match := range constructor.FindAllSubmatch(source, -1) {
				sites++
				name := string(match[2])
				if !strings.Contains(guide, "`"+name+"`") {
					missing[name] = true
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	// A refactor that hides the source literals must not silently shrink coverage.
	if sites < 20 {
		t.Errorf("found %d instrument constructor sites in non-test Go; want at least 20", sites)
	}
	if len(missing) != 0 {
		names := slices.Sorted(maps.Keys(missing))
		t.Errorf("docs/monitoring.md is missing instrument names: %s", strings.Join(names, ", "))
	}
}
