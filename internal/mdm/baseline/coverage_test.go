package baseline

import (
	"os"
	"slices"
	"testing"
)

func loadAssessed(t *testing.T) Assessed {
	t.Helper()
	raw, err := os.ReadFile("testdata/assessed_macos_families.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	assessed, err := ParseAssessed(raw)
	if err != nil {
		t.Fatal(err)
	}
	return assessed
}

func TestManifestCoversEveryAssessedFamilyExactlyOnce(t *testing.T) {
	m := current(t)
	assessed := loadAssessed(t)
	report := Coverage(m, assessed)
	t.Logf("baseline %s: %d assessed families, rows by disposition %v, unmapped %v, unassessed %v",
		m.Revision, len(assessed.Families), report.Rows, report.Unmapped, report.Unassessed)
	if !report.Complete() {
		t.Fatalf("coverage incomplete: unmapped %v unassessed %v", report.Unmapped, report.Unassessed)
	}
	pairs := 0
	for _, family := range assessed.Families {
		pairs += len(family.Templates)
	}
	if pairs != len(m.Rows) {
		t.Fatalf("%d assessed pairs, %d rows: some pair is not accounted for exactly once", pairs, len(m.Rows))
	}
}

func TestCoverageReportsAnUnmappedFamily(t *testing.T) {
	m := current(t)
	m.Rows = slices.DeleteFunc(slices.Clone(m.Rows), func(r Row) bool { return r.Key == "server/power" })
	report := Coverage(m, loadAssessed(t))
	if report.Complete() || !slices.Contains(report.Unmapped, Gap{Family: "power", Template: TemplateServer}) {
		t.Fatalf("missing server/power not reported: %+v", report)
	}
	m = current(t)
	m.Rows = append(slices.Clone(m.Rows), absent(TemplateLaptop, "power", "x-reason", "x-review"))
	if report := Coverage(m, loadAssessed(t)); !slices.Contains(report.Unassessed, Gap{Family: "power", Template: TemplateLaptop}) {
		t.Fatalf("row for an unassessed pair not reported: %+v", report)
	}
}

func TestAssessedFixtureIsStrict(t *testing.T) {
	for _, raw := range []string{
		`{"format":"brewmdm.macos-baseline.assessed.v1","families":[{"id":"com.vendor.domain","templates":["laptop"]}]}`,
		`{"format":"brewmdm.macos-baseline.assessed.v1","families":[{"id":"vpn","templates":["kiosk"]}]}`,
		`{"format":"brewmdm.macos-baseline.assessed.v1","families":[{"id":"vpn","templates":["laptop"],"values":["x"]}]}`,
		// Trailing JSON after the document is refused, not ignored.
		`{"format":"brewmdm.macos-baseline.assessed.v1","families":[{"id":"vpn","templates":["laptop"]}]}{"families":[]}`,
		`{"format":"brewmdm.macos-baseline.assessed.v1","families":[{"id":"vpn","templates":["laptop"]}]} trailing`,
		`{"format":"brewmdm.macos-baseline.assessed.v1","families":[{"id":"vpn","templates":["laptop"]}]}[]`,
	} {
		if _, err := ParseAssessed([]byte(raw)); err == nil {
			t.Errorf("ParseAssessed accepted %s", raw)
		}
	}
}
