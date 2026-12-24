package baseline

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

// AssessedFormat versions the assessed-family inventory document.
const AssessedFormat = "brewmdm.macos-baseline.assessed.v1"

// AssessedFamily is one configuration family found in the private estate
// inventory, with the templates whose cohort carried it.
type AssessedFamily struct {
	ID        string     `json:"id"`
	Templates []Template `json:"templates"`
}

// Assessed is a placeholder-only mirror of the private inventory's family list.
type Assessed struct {
	Format   string           `json:"format"`
	Families []AssessedFamily `json:"families"`
}

// ParseAssessed decodes an assessed-family document strictly.
func ParseAssessed(raw []byte) (Assessed, error) {
	var assessed Assessed
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&assessed); err != nil {
		return Assessed{}, fmt.Errorf("decode assessed families: %w", err)
	}
	// A second JSON value (or any trailing byte) after the document is refused.
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return Assessed{}, errors.New("assessed families document has trailing data")
	}
	if assessed.Format != AssessedFormat {
		return Assessed{}, fmt.Errorf("assessed families format is not %q", AssessedFormat)
	}
	for _, family := range assessed.Families {
		if !familyPattern.MatchString(family.ID) || len(family.Templates) == 0 {
			return Assessed{}, fmt.Errorf("assessed family %q is malformed", family.ID)
		}
		for _, template := range family.Templates {
			if !template.valid() {
				return Assessed{}, fmt.Errorf("assessed family %q names an unknown template", family.ID)
			}
		}
	}
	return assessed, nil
}

// Gap is one (family, template) pair that coverage found wrong.
type Gap struct {
	Family   string   `json:"family"`
	Template Template `json:"template"`
}

// CoverageReport accounts for every assessed family exactly once per template.
type CoverageReport struct {
	// Unmapped assessed pairs with no row.
	Unmapped []Gap `json:"unmapped"`
	// Unassessed rows whose family/template the inventory never carried.
	Unassessed []Gap `json:"unassessed"`
	// Rows counts every manifest row by disposition.
	Rows map[Disposition]int `json:"rows"`
}

// Complete reports zero unmapped and zero unassessed rows.
func (r CoverageReport) Complete() bool { return len(r.Unmapped) == 0 && len(r.Unassessed) == 0 }

// Coverage maps the inventory onto the manifest. Rows are unique per
// template/family by key, so a covered pair is covered exactly once.
func Coverage(m Manifest, assessed Assessed) CoverageReport {
	report := CoverageReport{Rows: map[Disposition]int{}}
	want := map[Gap]bool{}
	for _, family := range assessed.Families {
		for _, template := range family.Templates {
			want[Gap{Family: family.ID, Template: template}] = true
		}
	}
	have := map[Gap]bool{}
	for _, row := range m.Rows {
		pair := Gap{Family: row.Family, Template: row.Template}
		have[pair] = true
		report.Rows[row.Disposition]++
		if !want[pair] {
			report.Unassessed = append(report.Unassessed, pair)
		}
	}
	for pair := range want {
		if !have[pair] {
			report.Unmapped = append(report.Unmapped, pair)
		}
	}
	order := func(a, b Gap) int {
		if c := strings.Compare(a.Family, b.Family); c != 0 {
			return c
		}
		return strings.Compare(string(a.Template), string(b.Template))
	}
	slices.SortFunc(report.Unmapped, order)
	slices.SortFunc(report.Unassessed, order)
	return report
}
