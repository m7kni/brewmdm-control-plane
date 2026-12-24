package thirdpartypatcher

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The package can be complete while the patcher's helper is not there yet, or
// is another version. Sending the package again repairs only its own files.
func TestDefinitionReadingSeparatesThePackageFromTheHelper(t *testing.T) {
	t.Parallel()
	review := audioDefinitions()
	entries := make([]ObservedFile, 0, 4)
	for _, file := range review.Fixed() {
		entries = append(entries, ObservedFile{Path: file.Path, Size: file.Size, SHA256: file.SHA256})
	}
	helper := slices.IndexFunc(entries, func(entry ObservedFile) bool { return entry.Path == review.Helper.Path })
	if len(entries) != 4 || helper != 3 {
		t.Fatalf("the review names %d files with its helper at %d", len(entries), helper)
	}
	changed := func(at int) []ObservedFile {
		out := slices.Clone(entries)
		out[at].SHA256 = strings.Repeat("0", 64)
		return out
	}
	root := 0
	owned := slices.Clone(entries)
	owned[0].UID, owned[0].GID, owned[0].Mode = &root, &root, &root
	for name, check := range map[string]struct {
		files    []ObservedFile
		state    string
		packaged bool
	}{
		"every file":                 {entries, DefinitionFilesInstalled, true},
		"no helper yet":              {entries[:3], DefinitionFilesHelperPending, true},
		"another helper":             {changed(3), DefinitionFilesDifferent, true},
		"another packaged file":      {changed(1), DefinitionFilesDifferent, false},
		"a packaged file is missing": {entries[1:], DefinitionFilesIncomplete, false},
		"nothing there":              {nil, DefinitionFilesIncomplete, false},
		"a repeated file":            {append(slices.Clone(entries), entries[0]), DefinitionFilesDifferent, false},
		"an owner nobody measured":   {owned, DefinitionFilesDifferent, false},
	} {
		raw, err := json.Marshal(check.files)
		if err != nil {
			t.Fatal(err)
		}
		if state, packaged := review.Compare(EvidenceDigestSize, raw); state != check.state || packaged != check.packaged {
			t.Errorf("%s: got %s, packaged %t; want %s, %t", name, state, packaged, check.state, check.packaged)
		}
	}
	if state, packaged := review.Compare("inferred", []byte("[]")); state != DefinitionFilesDifferent || packaged {
		t.Errorf("an unknown evidence kind shows %s, packaged %t", state, packaged)
	}
}
