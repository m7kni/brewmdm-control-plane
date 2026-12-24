package baseline

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The console binding form offers the placeholder vocabulary as a closed
// select. It must be exactly the manifest's, or the form either offers a
// placeholder the server refuses or hides one the baseline needs.
func TestConsoleBindingFormOffersExactlyThePlaceholderVocabulary(t *testing.T) {
	source, err := os.ReadFile("../../../web/src/features/mdm-baseline/mdm-baseline-api.ts")
	if err != nil {
		t.Fatal(err)
	}
	block := regexp.MustCompile(`(?s)export const baselinePlaceholders = \[(.*?)\] as const`).FindSubmatch(source)
	if block == nil {
		t.Fatal("console placeholder list not found")
	}
	var console []string
	for _, match := range regexp.MustCompile(`'([^']*)'`).FindAllStringSubmatch(string(block[1]), -1) {
		console = append(console, match[1])
	}
	want := slices.Clone(Placeholders)
	if !slices.Equal(console, want) {
		t.Fatalf("console placeholders = %s, want %s", strings.Join(console, " "), strings.Join(want, " "))
	}
}
