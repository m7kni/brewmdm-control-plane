package thirdpartypatcher

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func fixture(t *testing.T) (*Release, Limits) {
	t.Helper()
	catalogue, err := NewCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	release, found := catalogue.Release(DefaultRelease)
	if !found {
		t.Fatal("the default release is not selectable")
	}
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	return release, limits
}

// The pinned profile examples are the bytes the release's digests name, so a
// changed example cannot ship under an old review.
func TestPinnedExamplesMatchTheirRecordedDigests(t *testing.T) {
	release, _ := fixture(t)
	if len(release.Revision) != 40 || release.Package == nil || len(release.Package.SHA256) != 64 || release.Package.Version != release.Tag {
		t.Fatalf("release %s does not pin its revision and package", release.Tag)
	}
	recorded := map[string]string{}
	for _, file := range release.Files {
		recorded[file.Path] = file.SHA256
	}
	for path, raw := range map[string][]byte{NotifierExamplePath: release.notifier, AccessExamplePath: release.access} {
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != recorded[path] {
			t.Errorf("%s differs from its recorded digest", path)
		}
	}
}

// Every embedded directory holds parts of upstream files, so each ships upstream's
// own notice, byte for byte as its release pins it.
func TestEveryEmbeddedCopyShipsTheUpstreamNotice(t *testing.T) {
	directories, err := catalogueFiles.ReadDir("catalogue")
	if err != nil || len(directories) != 3 {
		t.Fatalf("embedded directories = %v %v", directories, err)
	}
	for _, directory := range directories {
		release, err := loadRelease(directory.Name())
		if err != nil {
			t.Errorf("%s: %v", directory.Name(), err)
			continue
		}
		notice, err := catalogueFiles.ReadFile("catalogue/" + directory.Name() + "/LICENSE")
		if err != nil {
			t.Error(err)
			continue
		}
		sum := sha256.Sum256(notice)
		index := slices.IndexFunc(release.Files, func(file File) bool { return file.Path == "LICENSE" })
		if index < 0 || release.Files[index].SHA256 != hex.EncodeToString(sum[:]) || !strings.Contains(string(notice), "Permission is hereby granted, free of charge") {
			t.Errorf("%s does not ship its pinned notice", directory.Name())
		}
	}
}

// Every name any pinned upstream file mentions has exactly one treatment, and
// every treatment names something upstream mentions.
func TestEveryUpstreamKeyHasExactlyOneTreatment(t *testing.T) {
	release, _ := fixture(t)
	treatments := map[string]int{}
	for _, control := range controls {
		treatments[control.Key]++
	}
	for key := range fixedValues {
		treatments[key]++
	}
	for _, key := range titleKeys {
		treatments[key]++
	}
	for key, reason := range exclusions {
		treatments[key]++
		if reason == "" {
			t.Errorf("%s is excluded with no reason", key)
		}
	}
	for _, key := range release.Keys {
		if treatments[key.Name] != 1 {
			t.Errorf("%s has %d treatments", key.Name, treatments[key.Name])
		}
		mapping, _ := MapKey(key.Name)
		if mapping.Disposition != DispositionExcluded && !release.Reads(key.Name) {
			t.Errorf("%s is written, and the release does not read it", key.Name)
		}
		delete(treatments, key.Name)
	}
	for key := range treatments {
		t.Errorf("%s is treated, and no upstream file mentions it", key)
	}
}

// The released package and its source agree on what is read. A name the source
// reads but no released program carries would be a setting that does nothing.
func TestReleasedProgramsCarryEveryNameTheSourceReads(t *testing.T) {
	release, _ := fixture(t)
	if len(release.Binaries) != 6 {
		t.Fatalf("release pins %d programs", len(release.Binaries))
	}
	for _, key := range release.Keys {
		if release.Reads(key.Name) != (len(key.ReadBy) != 0) {
			t.Errorf("%s: read by the source %v, carried by %v", key.Name, release.Reads(key.Name), key.ReadBy)
		}
	}
}

// Both example payloads name the programs the released package really carries:
// the notifier by its signed identifier, the privacy grant by its signed
// identifier and team.
func TestExamplePayloadsNameTheReleasedSignedPrograms(t *testing.T) {
	release, _ := fixture(t)
	signed := map[string]string{}
	for _, program := range release.Binaries {
		signed[program.Identifier] = program.Team
	}
	notifier := parse(t, release.notifier).Payload["NotificationSettings"].([]any)
	if len(notifier) != 1 || signed[notifier[0].(map[string]any)["BundleIdentifier"].(string)] == "" {
		t.Fatalf("notifier example names %v, released programs are %v", notifier, signed)
	}
	for service, entries := range parse(t, release.access).Payload["Services"].(map[string]any) {
		for _, entry := range entries.([]any) {
			grant := entry.(map[string]any)
			identifier, requirement := grant["Identifier"].(string), grant["CodeRequirement"].(string)
			if team := signed[identifier]; team == "" || !strings.Contains(requirement, `identifier "`+identifier+`"`) || !strings.HasSuffix(requirement, "certificate leaf[subject.OU] = "+team) {
				t.Errorf("%s grants %s to %q, released programs are %v", service, identifier, requirement, signed)
			}
		}
	}
}

// A written value has the type the released source reads. Upstream's manifest
// gives one key another type, which the program would ignore.
func TestControlTypesAreTheOnesTheReleaseReads(t *testing.T) {
	release, _ := fixture(t)
	var differs []string
	for _, control := range controls {
		key, found := release.Key(control.Key)
		if !found {
			t.Errorf("%s is not upstream", control.Key)
			continue
		}
		want := propertyType(control.Preset)
		if key.Type != want {
			t.Errorf("%s is %s upstream and %s here", control.Key, key.Type, want)
		}
		for _, choice := range control.Choices {
			if propertyType(choice.Value) != want {
				t.Errorf("%s choice %v has another type", control.Key, choice.Value)
			}
		}
		if key.ManifestType != key.Type {
			differs = append(differs, control.Key)
		}
	}
	if !slices.Equal(differs, []string{"DeferralTimerFocus"}) {
		t.Errorf("keys whose manifest type differs = %v", differs)
	}
}

// The committed diffs are what the pinned releases give, so a review reads the
// real additions, removals, type and default changes.
func TestCommittedDiffsMatchThePinnedReleases(t *testing.T) {
	for _, pair := range [][2]string{{"1.5.0", "1.5.5"}, {"1.5.5", "main-70afd789"}} {
		from, err := loadRelease(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		to, err := loadRelease(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join("catalogue", "diff-"+pair[0]+"-to-"+pair[1]+".json")) // #nosec G304 -- fixed fixture names.
		if err != nil {
			t.Fatal(err)
		}
		var committed ReleaseDiff
		if err := json.Unmarshal(raw, &committed); err != nil {
			t.Fatal(err)
		}
		got, _ := json.Marshal(CompareReleases(from, to))
		want, _ := json.Marshal(committed)
		if string(got) != string(want) {
			t.Errorf("%v: diff = %s, committed %s", pair, got, want)
		}
	}
}

func TestCompareReleasesReportsEveryKindOfChange(t *testing.T) {
	from := &Release{Tag: "1", Keys: []Key{{Name: "Gone", Type: "string"}, {Name: "Kept", Type: "integer", ManifestDefault: json.RawMessage("1"), SourceDefault: "1"}}, Files: []File{{Path: "a", SHA256: "x"}}}
	to := &Release{Tag: "2", Keys: []Key{{Name: "Kept", Type: "string", ManifestDefault: json.RawMessage("2"), SourceDefault: "3", Choices: []string{"a"}}, {Name: "New", Type: "boolean"}}, Files: []File{{Path: "a", SHA256: "y"}, {Path: "b", SHA256: "z"}}}
	diff := CompareReleases(from, to)
	if !slices.Equal(diff.Added, []string{"New"}) || !slices.Equal(diff.Removed, []string{"Gone"}) || len(diff.Files) != 2 {
		t.Fatalf("diff = %+v", diff)
	}
	fields := make([]string, 0, len(diff.Changed))
	for _, change := range diff.Changed {
		fields = append(fields, change.Name+"."+change.Field)
	}
	if !slices.Equal(fields, []string{"Kept.type", "Kept.manifestDefault", "Kept.sourceDefault", "Kept.choices"}) {
		t.Fatalf("changes = %v", fields)
	}
}

// Upstream's main branch differs from the release and cannot be selected, so it
// changes nothing a customer publishes.
func TestAnUnreleasedRevisionCannotBeSelected(t *testing.T) {
	catalogue, err := NewCatalogue()
	if err != nil {
		t.Fatal(err)
	}
	reference, err := loadRelease("main-70afd789")
	if err != nil {
		t.Fatal(err)
	}
	if reference.Released {
		t.Fatal("main is recorded as a release")
	}
	release, limits := fixture(t)
	if len(CompareReleases(release, reference).Changed) == 0 {
		t.Fatal("main no longer differs; the fixture proves nothing")
	}
	if _, found := catalogue.Release(reference.Tag); found {
		t.Fatal("main can be selected")
	}
	service := &Service{catalogue: catalogue, limits: limits}
	preview, err := service.preview(reference.Tag, Preset(release))
	if err != nil || preview.Rendered != nil || len(preview.Issues) != 1 || preview.Issues[0].Code != "unsupported-release" {
		t.Fatalf("preview on main = %+v %v", preview, err)
	}
}
