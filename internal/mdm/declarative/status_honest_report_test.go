package declarative

import (
	"fmt"
	"strings"
	"testing"
)

// A Mac with a few hundred declarations reports them all in one item. That is an
// honest report, so the item is stored whole.
func TestStatusReportWithHundredsOfDeclarationsKeepsThem(t *testing.T) {
	t.Parallel()
	entries := make([]string, 300)
	for index := range entries {
		entries[index] = fmt.Sprintf(`{"active":true,"identifier":"com.example.configuration.%d","server-token":"%064d","valid":"valid"}`, index, index)
	}
	report := `{"Errors":[],"FullReport":true,"StatusItems":{"management.declarations":{"activations":[],"assets":[],"configurations":[` + strings.Join(entries, ",") + `],"management":[]}}}`
	projection, err := ProjectStatusReport([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range projection.Facts {
		if fact.Path == "management.declarations" {
			return
		}
	}
	t.Fatalf("a %d-byte report lost its declarations, dropped=%d", len(report), projection.DroppedTally)
}
