package customattribute

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
)

// Every separator a person can type between the words of a label gives the same
// answer, whatever the label is.
func TestSensitiveInventoryLabelTreatsSeparatorsAlike(t *testing.T) {
	separators := []string{
		" ", "  ", "-", "_", ".", " - ", ". ", "\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212",
		"\u00a0", "\u2007", "\u202f", "\u3000", "\u200b", "\u00ad",
	}
	for _, tc := range []struct {
		first, second string
		sensitive     bool
	}{
		{"Private", "key", true}, {"private", "key", true}, {"API", "password", true}, {"admin", "pin", true},
		{"Wi", "Fi PSK", true}, {"Config", "detail", false}, {"Pin", "included", false}, {"Cycle", "count", false},
	} {
		for _, separator := range separators {
			label := tc.first + separator + tc.second
			if got := sensitiveInventoryLabel(label, auditexport.KindString); got != tc.sensitive {
				t.Errorf("label %q: masked = %t, want %t", label, got, tc.sensitive)
			}
		}
	}
	if sensitiveInventoryLabel("", auditexport.KindString) || sensitiveInventoryLabel(" - . ", auditexport.KindString) {
		t.Error("a label with no word must not mask")
	}
}
