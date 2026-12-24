package declarative

import "testing"

// Synthetic reports, not device captures: shaped from repository status-report
// examples and the available Apple status report protocol schema.
func TestStatusReportValidationAcceptsEveryAppleFixture(t *testing.T) {
	t.Parallel()
	fixtures := []struct{ name, report string }{
		{"empty full", `{"StatusItems":{},"Errors":[],"FullReport":true}`},
		{"partial with reason", `{"StatusItems":{},"Errors":[{"StatusItem":"device.model.identifier","Reasons":[{"Code":"unavailable","Description":"Unavailable","Details":{}}]}],"FullReport":false}`},
		{"extra keys", `{"StatusItems":{},"Errors":[],"FutureKey":"value"}`},
	}
	if _, err := canonicalStatusReport([]byte(`{"StatusItems":{}}`)); err == nil {
		t.Fatal("negative control without Errors was accepted")
	}
	for _, fixture := range fixtures {
		t.Run(fixture.name, func(t *testing.T) {
			_, err := canonicalStatusReport([]byte(fixture.report))
			if err != nil {
				t.Fatalf("fixture refused: %v", err)
			}
		})
	}
}
