package thirdpartypatcher

import "testing"

func TestAssignmentConsentLimitsEvenFollowingPreferences(t *testing.T) {
	title := AppAutoPatchTitle{ItemID: "item", PatcherLabel: "tool", TargetBundleIdentifier: "com.example.tool", PublisherTeamID: "ABCDEFGHIJ", Install: InstallUpdate}
	p := AppAutoPatchPreview{Release: "4.1.0-160", InstallerSHA256: "installer", Preferences: AppAutoPatchProfileDigest{SHA256: "preferences"}, Titles: []AppAutoPatchTitle{title}}
	p.ContentSHA256 = p.contentDigest()
	a := storedAssignment{AssignmentSummary: AssignmentSummary{ContentSHA256: p.ContentSHA256, PublicationPolicy: "fixed"}, release: p.Release, installer: "installer", preferences: "preferences", titles: reviewBindings(p.Titles)}
	if !a.accepts(p) {
		t.Fatal("fixed refused identical content")
	}
	reworded := p
	reworded.ReplacementNotice = "Other wording."
	reworded.ContentSHA256 = reworded.contentDigest()
	if a.accepts(reworded) {
		t.Fatal("fixed accepted a notice nobody consented to")
	}
	p.Preferences.SHA256 = "new preferences"
	p.ContentSHA256 = p.contentDigest()
	if a.accepts(p) {
		t.Fatal("fixed followed changed preferences")
	}
	a.PublicationPolicy = "follow-published"
	if !a.accepts(p) {
		t.Fatal("explicit following refused compatible preferences")
	}
	for name, change := range map[string]func(*AppAutoPatchPreview){
		"notice":      func(p *AppAutoPatchPreview) { p.ReplacementNotice = "Other wording." },
		"installer":   func(p *AppAutoPatchPreview) { p.InstallerSHA256 = "replacement" },
		"release":     func(p *AppAutoPatchPreview) { p.Release = "next" },
		"added title": func(p *AppAutoPatchPreview) { p.Titles = append(p.Titles, AppAutoPatchTitle{ItemID: "second"}) },
		"mode":        func(p *AppAutoPatchPreview) { p.Titles[0].Install = InstallRequire },
		"publisher":   func(p *AppAutoPatchPreview) { p.Titles[0].PublisherTeamID = "OTHER" },
		"bundle":      func(p *AppAutoPatchPreview) { p.Titles[0].TargetBundleIdentifier = "com.example.other" },
		"label":       func(p *AppAutoPatchPreview) { p.Titles[0].PatcherLabel = "new-tool" },
	} {
		next := p
		next.Titles = []AppAutoPatchTitle{title}
		change(&next)
		if a.accepts(next) {
			t.Errorf("follow accepted changed %s", name)
		}
	}
	a.ContentSHA256 = ""
	if a.accepts(p) {
		t.Fatal("legacy assignment activated without consent")
	}
}

func TestAssignmentOverlap(t *testing.T) {
	matches := map[string]string{"direct": "one", "group": "one", "different": "two", "exclude": "excluded", "old": ""}
	for _, tc := range []struct {
		ids           []string
		state, digest string
	}{
		{[]string{"direct", "group"}, "assigned", "one"},
		{[]string{"direct", "different"}, "conflict", ""},
		{[]string{"old", "group"}, "review-required", ""},
		{[]string{"group", "different", "exclude"}, "excluded", ""},
	} {
		if got := resolveMac("mac", tc.ids, matches, true); got.State != tc.state || got.ContentSHA256 != tc.digest {
			t.Errorf("%v resolved to %+v", tc.ids, got)
		}
	}
}
