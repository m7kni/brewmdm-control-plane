package report

import (
	"errors"
	"strings"
	"testing"
)

func TestDigestHeadlinesRequiresDocumentArray(t *testing.T) {
	t.Parallel()
	for _, stored := range []string{"", `null`, `{}`, `[]`, `[`, `[null]`, `["report"]`, `[{"type":"software-inventory"}] []`} {
		if got, err := digestHeadlines(stored); !errors.Is(err, ErrUnavailable) || got != "" {
			t.Errorf("digestHeadlines(%q) = %q, %v; want no output and unavailable", stored, got, err)
		}
	}
}

func TestDigestHeadlinesCountsRequireSavedEvidence(t *testing.T) {
	t.Parallel()
	const unavailable = "Headline counts unavailable."
	for _, tc := range []struct {
		name string
		kind Type
		rows string
		want string
	}{
		{"explicit empty inventory", SoftwareInventory, `[]`, "0 package-version records across 0 package-device installations."},
		{"explicit empty outcomes", OperationOutcomes, `[]`, "0 of 0 terminal operation targets succeeded."},
		{"explicit empty policy violations", PolicyViolations, `[]`, "Missing required packages: 0; disallowed packages present: 0 (device and package pairs)."},
		{"explicit empty variants", EndpointUpdateVariants, `[]`, "Macs on production: 0; Macs on test: 0."},
		{"absent inventory rows", SoftwareInventory, "", unavailable},
		{"null outcomes", OperationOutcomes, `null`, unavailable},
		{"target-only outcomes", OperationOutcomes, `[{"kind":"target-outcome","outcome":"succeeded","operationCount":7}]`, unavailable},
		{"unrecognised outcome", OperationOutcomes, `[{"kind":"package-outcome","operationCount":7}]`, unavailable},
		{"aggregate-only policy violations", PolicyViolations, `[{"kind":"required-absent-aggregate","deviceCount":3}]`, unavailable},
		{"missing variant", EndpointUpdateVariants, `[{"kind":"endpoint-update-variant"}]`, unavailable},
		{"unrelated inventory row", SoftwareInventory, `[{"kind":"coverage","deviceCount":7}]`, unavailable},
		{"missing inventory count", SoftwareInventory, `[{"kind":"package-version"}]`, unavailable},
		{"fractional inventory count", SoftwareInventory, `[{"kind":"package-version","deviceCount":1.5}]`, unavailable},
		{"string inventory count", SoftwareInventory, `[{"kind":"package-version","deviceCount":"9"}]`, unavailable},
		{"negative inventory count", SoftwareInventory, `[{"kind":"package-version","deviceCount":-1}]`, unavailable},
		{"precise inventory count", SoftwareInventory, `[{"kind":"package-version","deviceCount":9007199254740993}]`, "1 package-version records across 9007199254740993 package-device installations."},
		{"inventory sum overflow", SoftwareInventory, `[{"kind":"package-version","deviceCount":9223372036854775807},{"kind":"package-version","deviceCount":1}]`, unavailable},
		{"compliance denominator overflow", CompliancePosture, `[{"kind":"summary","compliant":9223372036854775807,"nonCompliant":1,"unknown":0}]`, unavailable},
		{"missing fleet row", PatchCompliance, `[{"kind":"group","affectedDevices":2,"devices":7}]`, unavailable},
		{"missing measured fix denominator", PatchCompliance, `[{"kind":"fleet","affectedDevices":2,"devices":7,"openFindings":3,"overdueFindings":1,"fixedFindings":4}]`, unavailable},
		{"unscheduled title patch", TitlePatch, `[{"kind":"title","title":"synthetic-detail","desiredMatches":99},{"kind":"assigned-mac","desiredPosition":"matches"}]`, "Headline counts unavailable. Open reports to see the details."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stored := `[{"type":"` + string(tc.kind) + `","generatedAt":"2026-02-01T00:00:00Z",` +
				`"window":{"start":"2026-01-01T00:00:00Z","end":"2026-02-01T00:00:00Z"},"availability":{"complete":true}`
			if tc.rows != "" {
				stored += `,"rows":` + tc.rows
			}
			got, err := digestHeadlines(stored + `}]`)
			if err != nil {
				t.Fatal(err)
			}
			firstLine, _, _ := strings.Cut(got, "\n")
			if tc.kind != TitlePatch {
				_, firstLine, _ = strings.Cut(firstLine, ": ")
			}
			if firstLine != tc.want {
				t.Errorf("headline = %q, want %q", firstLine, tc.want)
			}
		})
	}
}
