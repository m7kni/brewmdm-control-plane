package advisory

import (
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestCommittedCandidateCataloguesAreInert pins the contract of every dated
// candidate under candidates/: it parses as a catalogue, records both source
// digests, and approves nothing, so committing one can never map a formula.
func TestCommittedCandidateCataloguesAreInert(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("candidates", "*.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatal("no committed candidate catalogue under candidates/")
	}
	for _, path := range paths {
		t.Run(filepath.Base(path), func(t *testing.T) {
			file, err := os.Open(path) // #nosec G304 -- fixed repository path from Glob.
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = file.Close() }()
			reader, err := gzip.NewReader(file)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			catalogue, err := ParseCatalogue(raw)
			if err != nil {
				t.Fatalf("parse candidate: %v", err)
			}
			if catalogue.HomebrewSnapshot.SHA256 == "" || catalogue.OSVSnapshot.SHA256 == "" {
				t.Fatal("candidate must record both input digests")
			}
			if catalogue.HomebrewSnapshot.FetchedAt.IsZero() || catalogue.OSVSnapshot.FetchedAt.IsZero() {
				t.Fatal("candidate must record both fetch times")
			}
			if len(catalogue.Rows) == 0 {
				t.Fatal("candidate has no rows")
			}
			for _, row := range catalogue.Rows {
				if row.Disposition == CatalogueDispositionApproved {
					t.Fatalf("candidate approves %s", row.Formula.Token)
				}
			}
		})
	}
}
