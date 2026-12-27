package thirdpartypatcher

import (
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/thirdpartypatcher/aaprelease"
)

func sharedReviewFiles() []DefinitionFile {
	return []DefinitionFile{
		{"Installomator.sh", 677099, "3ed5d385cd8d4a0d8f61c58ee11d89322f0298ed4700863a62cb13857ff175db"},
		{"fragments/functions.sh", 43023, "85f8a4cde460a18bef503977563101e73739dc7a238295f828126039cd1ae29b"},
		{"fragments/labels/audacity3.sh", 503, "4d4c30a0ab7dac9ef24df70499c4b3866e799fd1ee402a344d16f6d57e49a8ce"},
		{"fragments/labels/firefoxpkg.sh", 390, "aa9e74512cb9d03e7d5c5f844a444ee5359c68ca50e96e57946292d2d330afc3"},
		{"fragments/labels/googlechromepkg.sh", 978, "fa937ec24ea34cf90fd185abe3ae056444dfc36524c6b420f2348c1eccd58a5c"},
		{"fragments/labels/microsoftedge.sh", 368, "9bcb4ca650d0a51b7ed820ee313a9055c1dd784bd45f1aff66f8ef35f0de3f7c"},
		{"fragments/labels/nextcloud.sh", 255, "f08d01f05c640cc2b09e3e5334c2ddbacba995ffafb6be13f461e40b43c9899b"},
		{"LabelVersionHelper.zsh", 11179, "a9fcbb608f4ce28d8dc7c20b4662728f6dfcde35cc2a3906fbf587c197228aa8"},
	}
}

func TestSharedDefinitionReviewOffersOnlyReviewedTitles(t *testing.T) {
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	s := Service{limits: limits}
	ignore := true
	input := AppAutoPatchPreviewInput{Release: AppAutoPatchPreviewRelease, IgnoreExternalDrives: &ignore}
	pin := aaprelease.Pinned()
	want := sharedReviewFiles()
	all := []AppAutoPatchTitle{{ItemID: "audio", PatcherLabel: "audacity", TargetBundleIdentifier: "org.audacityteam.audacity", PublisherTeamID: "6ZE93BN9HZ", Install: InstallUpdate}}
	for _, tc := range []struct{ label, bundle, team string }{
		{"firefoxpkg", "org.mozilla.firefox", "43AQ936H96"},
		{"googlechromepkg", "com.google.Chrome", "EQHXZ8M8AV"},
		{"microsoftedge", "com.microsoft.edgemac", "UBF8T346G9"},
		{"nextcloud", "com.nextcloud.desktopclient", "NKUJUXUJ3B"},
	} {
		title := AppAutoPatchTitle{ItemID: tc.label, PatcherLabel: tc.label, TargetBundleIdentifier: tc.bundle, PublisherTeamID: tc.team, Install: InstallUpdate}
		all = append(all, title)
		manifest, ok := ReviewedDefinitions(pin, title)
		if !ok {
			t.Fatalf("missing shared package review for %s", tc.label)
		}
		if manifest.CanonicalLabel != tc.label || manifest.AppTeam() != tc.team || !slices.Equal(manifest.Fixed(), want) || !MatchesDefinitionReadback(pin, title, want) {
			t.Fatalf("wrong shared review for %s: %+v", tc.label, manifest)
		}
		if MatchesDefinitionReadback(pin, title, want[:len(want)-1]) {
			t.Fatalf("missing helper accepted for %s", tc.label)
		}
		for _, change := range []func(*AppAutoPatchTitle){
			func(v *AppAutoPatchTitle) { v.Install = InstallRequire }, func(v *AppAutoPatchTitle) { v.PatcherLabel += "beta" },
			func(v *AppAutoPatchTitle) { v.TargetBundleIdentifier += ".beta" }, func(v *AppAutoPatchTitle) { v.PublisherTeamID = "EXAMPLE001" },
		} {
			bad := title
			change(&bad)
			if _, ok := ReviewedDefinitions(pin, bad); ok {
				t.Fatalf("accepted mismatched title: %+v", bad)
			}
			if _, err := s.renderReview(input, []AppAutoPatchTitle{all[0], bad}, nil); !errors.Is(err, ErrInvalid) {
				t.Fatalf("accepted a mismatched title alongside Audacity: %+v, %v", bad, err)
			}
		}
		preview, err := s.renderReview(input, []AppAutoPatchTitle{title}, nil)
		if err != nil || preview.definitions == nil || preview.definitions.CanonicalLabel != tc.label || preview.TitlePreferencesSHA256 == "" {
			t.Fatalf("missing review for %s: %+v, %v", tc.label, preview, err)
		}
	}
	if !slices.Equal(CurrentDefinitionSource().Fixed(), want) || !slices.Equal(LegacyDefinitionSource().Fixed(), []DefinitionFile{want[0], want[1], want[2], want[7]}) {
		t.Fatal("the new and legacy packages must each keep their exact files")
	}
	preview, err := s.renderReview(input, all, nil)
	if err != nil || preview.definitions == nil || !slices.Equal(preview.definitions.Fixed(), want) {
		t.Fatalf("shared review: %+v, %v", preview, err)
	}
	profile, err := renderAppAutoPatchTitleProfile(ignore, input.Settings, preview.definitions.labels(), limits)
	values, _ := appAutoPatchPayloads(t, profile, err)
	labels := []any{"audacity3", "firefoxpkg", "googlechromepkg", "microsoftedge", "nextcloud"}
	if !reflect.DeepEqual(values["OptionalLabels"], labels) || values["RequiredLabels"] != nil || profile.SHA256 != preview.TitlePreferencesSHA256 {
		t.Fatalf("wrong update-only preferences: %+v", values)
	}
	for i, title := range all {
		wantTeam := title.PublisherTeamID
		if i == 0 {
			wantTeam = "6EPAF2X3PR"
		}
		if label, team := preview.definitions.claimPublisher(title.PatcherLabel); label != labels[i] || team != wantTeam {
			t.Fatalf("%s reports under %s with publisher %s", title.PatcherLabel, label, team)
		}
	}
	reversed := slices.Clone(all)
	slices.Reverse(reversed)
	again, err := s.renderReview(input, reversed, nil)
	if err != nil || again.ContentSHA256 != preview.ContentSHA256 || again.TitlePreferencesSHA256 != preview.TitlePreferencesSHA256 ||
		!slices.Equal(reviewBindings(again.Titles), reviewBindings(preview.Titles)) {
		t.Fatalf("reordering the same selection changed consent: %+v, %v", again, err)
	}
	for _, extra := range []AppAutoPatchTitle{all[1], {PatcherLabel: "example", TargetBundleIdentifier: "com.example.tool", Install: InstallUpdate}} {
		if _, err := s.renderReview(input, append(slices.Clone(all), extra), nil); !errors.Is(err, ErrInvalid) {
			t.Fatalf("accepted a duplicate or unreviewed selection: %+v, %v", extra, err)
		}
	}
}

func TestDefinitionCompatibilityAndReadback(t *testing.T) {
	pin := aaprelease.Pinned()
	title := AppAutoPatchTitle{PatcherLabel: "audacity3", TargetBundleIdentifier: "org.audacityteam.audacity", PublisherTeamID: "6ZE93BN9HZ", Install: InstallUpdate}
	manifest, ok := ReviewedDefinitions(pin, title)
	if !ok || manifest.CanonicalLabel != "audacity3" || manifest.Source != "https://raw.githubusercontent.com/Installomator/Installomator/429b09884af16d8e26dba14c5573051c2b004df8/" || manifest.Root != "/Library/Application Support/AppAutoPatch/Installomator/" {
		t.Fatal("missing pinned source")
	}
	title.PatcherLabel = "audacity"
	if alias, ok := ReviewedDefinitions(pin, title); !ok || !reflect.DeepEqual(alias, manifest) {
		t.Fatal("alias did not select the same source")
	}
	for _, change := range []func(*AppAutoPatchTitle){
		func(v *AppAutoPatchTitle) { v.Install = InstallRequire },
		func(v *AppAutoPatchTitle) { v.TargetBundleIdentifier = "com.example.other" },
		func(v *AppAutoPatchTitle) { v.PublisherTeamID = "ABCDEFGHIJ" },
		func(v *AppAutoPatchTitle) { v.PatcherLabel = "audacity4" },
	} {
		next := title
		change(&next)
		if _, ok := ReviewedDefinitions(pin, next); ok {
			t.Errorf("accepted mismatched title: %+v", next)
		}
	}
	observed := []DefinitionFile{
		{"LabelVersionHelper.zsh", 11179, "a9fcbb608f4ce28d8dc7c20b4662728f6dfcde35cc2a3906fbf587c197228aa8"},
		{"fragments/labels/audacity3.sh", 503, "4d4c30a0ab7dac9ef24df70499c4b3866e799fd1ee402a344d16f6d57e49a8ce"},
		{"Installomator.sh", 677099, "3ed5d385cd8d4a0d8f61c58ee11d89322f0298ed4700863a62cb13857ff175db"},
		{"fragments/functions.sh", 43023, "85f8a4cde460a18bef503977563101e73739dc7a238295f828126039cd1ae29b"},
	}
	if MatchesDefinitionReadback(pin, title, observed) {
		t.Fatal("the old package cannot start a new Audacity review")
	}
	observed = append(observed, sharedReviewFiles()[3:7]...)
	if !MatchesDefinitionReadback(pin, title, observed) {
		t.Fatal("refused matching unordered inventory")
	}
	for i := range observed {
		bad := slices.Clone(observed)
		bad[i].SHA256 = "changed"
		if MatchesDefinitionReadback(pin, title, bad) || MatchesDefinitionReadback(pin, title, slices.Delete(bad, i, i+1)) {
			t.Fatalf("accepted replacement or missing %s", observed[i].Path)
		}
	}
	stale := append(slices.Clone(observed), DefinitionFile{Path: "fragments/labels/audacity.sh"})
	if MatchesDefinitionReadback(pin, title, stale) {
		t.Fatal("accepted overlay with stale label")
	}
	other := pin
	other.Build = "161"
	if MatchesDefinitionReadback(other, title, observed) {
		t.Fatal("accepted unreviewed build")
	}
	other = pin
	other.SHA256 = observed[0].SHA256
	if MatchesDefinitionReadback(other, title, observed) {
		t.Fatal("accepted installer substitution under same build")
	}
	files := map[string][]byte{}
	for _, f := range observed[1:] {
		files[f.Path] = make([]byte, f.Size)
	}
	if VerifyDefinitionSource(pin, title, files) {
		t.Fatal("accepted same-sized substitutes")
	}
}

// The catalogue takes a package only from its item's publisher, the team that
// signed the installer. For audacity-macOS-3.7.9-universal.pkg (SHA-256
// ea15b556a08b8af51344fe872aa2c396aa6f6491e447b4c8f7edc12d7b986cfd) that is
// 6ZE93BN9HZ. The app in it is signed by 6EPAF2X3PR, which signs no installer,
// so an item with that publisher could never hold a version to start from.
func TestReviewedTitleTakesTheTeamThatSignsItsInstaller(t *testing.T) {
	title := AppAutoPatchTitle{PatcherLabel: "audacity3", TargetBundleIdentifier: "org.audacityteam.audacity", Install: InstallUpdate}
	for team, want := range map[string]bool{"6ZE93BN9HZ": true, "6EPAF2X3PR": false} {
		title.PublisherTeamID = team
		if _, ok := ReviewedDefinitions(aaprelease.Pinned(), title); ok != want {
			t.Errorf("title published by %s: reviewed = %v, want %v", team, ok, want)
		}
	}
}

func TestDefinitionReviewLocksSourceWithoutActivation(t *testing.T) {
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	profile, err := renderAppAutoPatchProfile(true, AppAutoPatchSettings{}, true, limits)
	if err != nil {
		t.Fatal(err)
	}
	values, _ := appAutoPatchPayloads(t, profile, nil)
	if values["InstallomatorUpdateDisable"] != true || values["SelfUpdateMethod"] != "Disabled" || !reflect.DeepEqual(values["IgnoredLabels"], []any{"*"}) || values["RequiredLabels"] != nil || values["OptionalLabels"] != nil {
		t.Fatalf("unexpected managed preferences: %+v", values)
	}
	manifest := audioDefinitions()
	p := AppAutoPatchPreview{Release: "4.1.0-160", InstallerSHA256: aaprelease.Pinned().SHA256,
		Preferences: AppAutoPatchProfileDigest{SHA256: profile.SHA256},
		Titles:      []AppAutoPatchTitle{{PatcherLabel: "audacity", TargetBundleIdentifier: "org.audacityteam.audacity", PublisherTeamID: "6ZE93BN9HZ", Install: InstallUpdate}},
	}
	// Hold the profile and title fixed to isolate the old digest's missing
	// definition binding. No publication policy may follow a source change.
	before := p.contentDigest()
	p.definitions = &manifest
	p.ContentSHA256 = p.contentDigest()
	for _, policy := range []string{"fixed", "follow-published"} {
		a := storedAssignment{AssignmentSummary: AssignmentSummary{ContentSHA256: before, PublicationPolicy: policy}, release: p.Release, installer: p.InstallerSHA256, preferences: profile.SHA256, titles: reviewBindings(p.Titles)}
		if a.accepts(p) {
			t.Fatalf("%s promoted planning consent", policy)
		}
		a.ContentSHA256 = p.ContentSHA256
		if !a.accepts(p) {
			t.Fatalf("%s refused matching manifest", policy)
		}
		changed := manifest
		changed.Files = slices.Clone(manifest.Files)
		changed.Files[1].SHA256 = "changed"
		next := p
		next.definitions = &changed
		next.ContentSHA256 = next.contentDigest()
		if a.accepts(next) {
			t.Fatalf("%s accepted changed companion bytes", policy)
		}
	}
}

func TestExistingAudacityConsentKeepsItsOriginalPackage(t *testing.T) {
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	s := Service{limits: limits}
	ignore := true
	input := AppAutoPatchPreviewInput{Release: AppAutoPatchPreviewRelease, IgnoreExternalDrives: &ignore}
	audio := AppAutoPatchTitle{ItemID: "audio", PatcherLabel: "audacity", TargetBundleIdentifier: "org.audacityteam.audacity", PublisherTeamID: "6ZE93BN9HZ", Install: InstallUpdate}
	now, err := s.renderReview(input, []AppAutoPatchTitle{audio}, nil)
	if err != nil || now.definitions == nil || !slices.Equal(now.definitions.Fixed(), sharedReviewFiles()) {
		t.Fatalf("new Audacity review: %+v, %v", now, err)
	}
	old := now
	original := LegacyDefinitionSource()
	old.definitions = &original
	old.ContentSHA256 = old.contentDigest()
	for _, policy := range []string{"fixed", "follow-published"} {
		a := storedAssignment{AssignmentSummary: AssignmentSummary{ContentSHA256: old.ContentSHA256, PublicationPolicy: policy},
			release: old.Release, installer: old.InstallerSHA256, preferences: old.Preferences.SHA256, ignore: ignore, titles: reviewBindings(old.Titles)}
		if a.accepts(now) {
			t.Fatalf("%s consent changed packages", policy)
		}
		got, ok := a.replay(now)
		if !ok || got.ContentSHA256 != old.ContentSHA256 || !got.definitions.SameSource(original) {
			t.Fatalf("%s consent lost the original package: %+v", policy, got)
		}
		changed := now
		changed.TitlePreferencesSHA256 = "changed"
		changed.ContentSHA256 = changed.contentDigest()
		if _, ok := a.replay(changed); ok {
			t.Fatalf("%s consent accepted different title preferences", policy)
		}
	}
}
