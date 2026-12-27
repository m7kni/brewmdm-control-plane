package pkgcatalogue

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/flatpkg"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
	"github.com/m7kni/brewmdm-protocol/go/definitionfiles"
)

func TestSharedDefinitionPackageAndEvidence(t *testing.T) {
	title := thirdpartypatcher.AppAutoPatchTitle{PatcherLabel: "firefoxpkg", TargetBundleIdentifier: "org.mozilla.firefox", PublisherTeamID: "43AQ936H96", Install: thirdpartypatcher.InstallUpdate}
	m, ok := thirdpartypatcher.ReviewedDefinitions(aaprelease.Pinned(), title)
	if !ok || m.SameSource(thirdpartypatcher.LegacyDefinitionSource()) || len(m.Fixed()) > definitionfiles.DefinitionFilesV1FilesPerScope {
		t.Fatal("shared source must fit one scope but not the legacy reader")
	}
	var installed []flatpkg.PackagedFile
	for _, file := range m.Files {
		digest, err := hex.DecodeString(file.SHA256)
		if err != nil || len(digest) != sha256.Size {
			t.Fatal("invalid reviewed digest")
		}
		installed = append(installed, flatpkg.PackagedFile{Path: m.Root + file.Path, Size: file.Size, SHA256: [sha256.Size]byte(digest), Mode: 0o755})
	}
	if _, ok := reviewedFiles(thirdpartypatcher.LegacyDefinitionSource(), installed); ok {
		t.Fatal("the original review accepted the shared package")
	}
	record, ok := reviewedFiles(thirdpartypatcher.CurrentDefinitionSource(), installed)
	if !ok {
		t.Fatal("shared review refused the packaged files")
	}
	files, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	review, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(review)
	if !definitionSourceMatches(files, review, digest[:]) {
		t.Fatal("hosted reader lost part of the review")
	}
	if state, packaged := m.Compare(EvidenceFileMetadata, files); state != DefinitionFilesHelperPending || !packaged {
		t.Fatalf("without helper: %s, %t", state, packaged)
	}
	installed[len(installed)-1].SHA256[0] ^= 1
	if _, ok := reviewedFiles(m, installed); ok {
		t.Fatal("accepted a changed last fragment")
	}
}

// reviewedDefinitionScope stands for a resolved scope over three reviewed files.
func reviewedDefinitionScope() (definitionScope, []thirdpartypatcher.DefinitionFile) {
	var scope definitionScope
	var files []thirdpartypatcher.DefinitionFile
	for i, path := range []string{"Installomator.sh", "fragments/functions.sh", "fragments/labels/example.sh"} {
		file := thirdpartypatcher.DefinitionFile{Path: path, Size: i + 1, SHA256: strings.Repeat(string(rune('a'+i)), 64)}
		scope.reviewed.Files = append(scope.reviewed.Files, file)
		scope.scope.Paths = append(scope.scope.Paths, path)
		files = append(files, file)
	}
	return scope, files
}

// AC1: a digest-and-size reading is stored with exactly path, size and digest.
// No owner, group or mode key is written, not even an empty one.
func TestDefinitionDigestAndSizeReadingStoresNoOwnerGroupOrMode(t *testing.T) {
	t.Parallel()
	scope, files := reviewedDefinitionScope()
	reversed := slices.Clone(files)
	slices.Reverse(reversed)
	entries, fixed := scope.reading(reversed)
	if !fixed || len(entries) != len(files) {
		t.Fatalf("a reading of the reviewed locations was not kept: %+v", entries)
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	var stored []map[string]any
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	for i, entry := range stored {
		if len(entry) != 3 || entry["path"] != files[i].Path || entry["sha256"] != files[i].SHA256 || entry["size"] != float64(files[i].Size) {
			t.Fatalf("stored entry %d is not exactly the sorted path, size and digest: %s", i, raw)
		}
	}
	if got, _ := scope.reviewed.Compare(EvidenceDigestSize, raw); got != DefinitionFilesInstalled {
		t.Fatalf("a complete matching reading shows %q", got)
	}
	outside := append(slices.Clone(files), thirdpartypatcher.DefinitionFile{Path: "fragments/labels/other.sh", Size: 1, SHA256: files[0].SHA256})
	if _, fixed := scope.reading(outside); fixed {
		t.Fatal("a reading outside the reviewed locations was kept")
	}
}

// Presence, size and digest decide what a reading shows. Owner and group count
// only where they were measured, and a digest-and-size reading may not carry them.
func TestDefinitionFileStateRestsOnPresenceSizeAndDigest(t *testing.T) {
	t.Parallel()
	scope, files := reviewedDefinitionScope()
	entry := func(file thirdpartypatcher.DefinitionFile, owner *int) map[string]any {
		out := map[string]any{"path": file.Path, "size": file.Size, "sha256": file.SHA256}
		if owner != nil {
			out["uid"], out["gid"], out["mode"] = *owner, 0, 0o755
		}
		return out
	}
	root, staff := 0, 501
	all := func(owner *int) []map[string]any {
		var out []map[string]any
		for _, file := range files {
			out = append(out, entry(file, owner))
		}
		return out
	}
	otherBytes, otherSize := files[1], files[1]
	otherBytes.SHA256, otherSize.Size = files[0].SHA256, files[1].Size+1
	for name, c := range map[string]struct {
		kind    string
		entries []map[string]any
		want    string
	}{
		"digest and size, all present":         {EvidenceDigestSize, all(nil), DefinitionFilesInstalled},
		"digest and size, one missing":         {EvidenceDigestSize, all(nil)[:2], DefinitionFilesIncomplete},
		"digest and size, nothing present":     {EvidenceDigestSize, []map[string]any{}, DefinitionFilesIncomplete},
		"digest and size, other bytes":         {EvidenceDigestSize, []map[string]any{entry(files[0], nil), entry(otherBytes, nil), entry(files[2], nil)}, DefinitionFilesDifferent},
		"digest and size, other size":          {EvidenceDigestSize, []map[string]any{entry(files[0], nil), entry(otherSize, nil), entry(files[2], nil)}, DefinitionFilesDifferent},
		"digest and size, claiming an owner":   {EvidenceDigestSize, all(&root), DefinitionFilesDifferent},
		"digest and size, repeated path":       {EvidenceDigestSize, []map[string]any{entry(files[0], nil), entry(files[0], nil)}, DefinitionFilesDifferent},
		"digest and size, unreviewed location": {EvidenceDigestSize, append(all(nil), map[string]any{"path": "fragments/labels/other.sh", "size": 1, "sha256": files[0].SHA256}), DefinitionFilesDifferent},
		"measured, owned by root":              {EvidenceFileMetadata, all(&root), DefinitionFilesInstalled},
		"measured, owned by a user":            {EvidenceFileMetadata, all(&staff), DefinitionFilesDifferent},
		"measured, without an owner":           {EvidenceFileMetadata, all(nil), DefinitionFilesDifferent},
		"an unknown kind":                      {"inferred", all(nil), DefinitionFilesDifferent},
	} {
		raw, err := json.Marshal(c.entries)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := scope.reviewed.Compare(c.kind, raw); got != c.want {
			t.Errorf("%s: shows %q, want %q", name, got, c.want)
		}
	}
	if got, _ := scope.reviewed.Compare(EvidenceDigestSize, []byte("{")); got != DefinitionFilesDifferent {
		t.Errorf("a malformed stored reading shows %q", got)
	}
}
