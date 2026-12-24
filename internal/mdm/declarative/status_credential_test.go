package declarative

import (
	"strings"
	"testing"
)

// The canonical report is what the store keeps as the accepted raw report. A
// device can report a credential status item unprompted, in the flat or the
// nested wire encoding; its value must not reach that stored document.
func TestCanonicalStatusReportMasksCredentialItemsByName(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-credential-value"
	for name, report := range map[string]string{
		"flat":   `{"StatusItems":{"mdm.push-token":"` + secret + `","mdm.push-magic":"` + secret + `","enhanced-logging.applecare-token":"` + secret + `","passcode.is-present":true},"Errors":[],"FullReport":true}`,
		"nested": `{"StatusItems":{"mdm":{"push-token":"` + secret + `","push-magic":"` + secret + `","is-shared-ipad":false},"enhanced-logging":{"applecare-token":"` + secret + `"},"passcode":{"is-present":true}},"Errors":[],"FullReport":true}`,
	} {
		canonical, err := canonicalStatusReport([]byte(report))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(canonical), secret) {
			t.Errorf("%s: canonical report retains a credential value: %s", name, canonical)
		}
		if !strings.Contains(string(canonical), "is-present") {
			t.Errorf("%s: non-credential item was removed: %s", name, canonical)
		}
		if name == "nested" && !strings.Contains(string(canonical), "is-shared-ipad") {
			t.Errorf("%s: sibling of a masked item was removed: %s", name, canonical)
		}
	}
}

// A duplicate key makes the decoded map keep only the last value, so a report
// whose surviving value carries no credential used to be stored as the raw wire
// bytes, with the earlier duplicate's credential still inside.
func TestCanonicalStatusReportDropsCredentialCarriedByDuplicateKey(t *testing.T) {
	t.Parallel()
	const secret = "synthetic-credential-value"
	for name, report := range map[string]string{
		"nested duplicate": `{"StatusItems":{"mdm":{"push-token":"` + secret + `"},"mdm":{"is-shared-ipad":false}},"Errors":[],"FullReport":true}`,
		"flat duplicate":   `{"StatusItems":{"mdm.push-token":"` + secret + `","mdm.push-token":"x","mdm.is-shared-ipad":false,"mdm.is-shared-ipad":true},"Errors":[],"FullReport":true}`,
		"inner duplicate":  `{"StatusItems":{"mdm":{"push-magic":"` + secret + `","push-magic":"x","is-shared-ipad":false}},"Errors":[],"FullReport":true}`,
		"item duplicate":   `{"StatusItems":{"passcode.is-present":"` + secret + `","passcode.is-present":true},"Errors":[],"FullReport":true}`,
	} {
		canonical, err := canonicalStatusReport([]byte(report))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if strings.Contains(string(canonical), secret) {
			t.Errorf("%s: canonical report retains a duplicate-key value: %s", name, canonical)
		}
	}
}
