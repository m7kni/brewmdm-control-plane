package command

import (
	"os"
	"strings"
	"testing"
)

// TestOperationQueriesNameTheirLikeEscape keeps every pattern match in the
// operations queries explicit about its escape character, so a caller that
// escapes %, _ and backslash is never relying on the server default.
func TestOperationQueriesNameTheirLikeEscape(t *testing.T) {
	t.Parallel()
	content, err := os.ReadFile("../../db/queries/operations.sql") // #nosec G304 -- static test-owned query source.
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range strings.Split(string(content), ";") {
		upper := strings.ToUpper(statement)
		offsets := []int{}
		for from := 0; ; {
			index := strings.Index(upper[from:], "ILIKE")
			if index < 0 {
				break
			}
			offsets = append(offsets, from+index)
			from += index + len("ILIKE")
		}
		for position, start := range offsets {
			end := len(upper)
			if position+1 < len(offsets) {
				end = offsets[position+1]
			}
			if !strings.Contains(upper[start:end], "ESCAPE") {
				line := 1 + strings.Count(string(content[:strings.Index(string(content), statement)]), "\n") + strings.Count(statement[:start], "\n")
				t.Errorf("db/queries/operations.sql line %d: ILIKE has no ESCAPE clause", line)
			}
		}
	}
}
