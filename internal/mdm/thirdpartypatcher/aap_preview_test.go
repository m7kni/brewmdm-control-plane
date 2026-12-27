package thirdpartypatcher

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestAppAutoPatchContentDigestBindsReviewedFields(t *testing.T) {
	t.Parallel()
	preview := AppAutoPatchPreview{
		Release: "4.1.0-160", InstallerSHA256: strings.Repeat("a", 64),
		Preferences: AppAutoPatchProfileDigest{Domain: "com.example.settings", Identifier: "com.example.profile", SHA256: strings.Repeat("b", 64)},
		Titles: []AppAutoPatchTitle{{
			ItemID: "11111111-1111-4111-8111-111111111111", DisplayName: "First",
			PatcherLabel: "example", TargetBundleIdentifier: "app.tools.demo", PublisherTeamID: "EXAMPLE001", Install: InstallUpdate,
		}},
	}
	want := preview.contentDigest()
	preview.Titles[0].DisplayName = "Renamed"
	if preview.contentDigest() != want {
		t.Fatal("a display name changed the digest of the same content")
	}
	for _, tc := range []struct {
		name string
		edit func(*AppAutoPatchPreview)
	}{
		{"release", func(p *AppAutoPatchPreview) { p.Release = "4.1.0-161" }},
		{"installer replacement", func(p *AppAutoPatchPreview) { p.InstallerSHA256 = strings.Repeat("c", 64) }},
		{"preference domain", func(p *AppAutoPatchPreview) { p.Preferences.Domain += ".other" }},
		{"profile identity", func(p *AppAutoPatchPreview) { p.Preferences.Identifier += ".other" }},
		{"preference bytes", func(p *AppAutoPatchPreview) { p.Preferences.SHA256 = strings.Repeat("d", 64) }},
		{"replacement notice", func(p *AppAutoPatchPreview) { p.ReplacementNotice = "Other wording." }},
		{"catalogue item", func(p *AppAutoPatchPreview) { p.Titles[0].ItemID = "22222222-2222-4222-8222-222222222222" }},
		{"label", func(p *AppAutoPatchPreview) { p.Titles[0].PatcherLabel = "other" }},
		{"bundle", func(p *AppAutoPatchPreview) { p.Titles[0].TargetBundleIdentifier += ".other" }},
		{"publisher", func(p *AppAutoPatchPreview) { p.Titles[0].PublisherTeamID = "EXAMPLE002" }},
		{"install mode", func(p *AppAutoPatchPreview) { p.Titles[0].Install = InstallRequire }},
		{"label and bundle boundary", func(p *AppAutoPatchPreview) {
			p.Titles[0].PatcherLabel = "examplea"
			p.Titles[0].TargetBundleIdentifier = "pp.tools.demo"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := preview
			changed.Titles = slices.Clone(preview.Titles)
			tc.edit(&changed)
			if changed.contentDigest() == want {
				t.Fatal("content digest stayed the same after the edit")
			}
		})
	}
	// With reviewed definitions the digest also covers what starts the title.
	manifest := audioDefinitions()
	preview.definitions, preview.TitlePreferencesSHA256 = &manifest, strings.Repeat("e", 64)
	want = preview.contentDigest()
	if preview.TitlePreferencesSHA256 = strings.Repeat("f", 64); preview.contentDigest() == want {
		t.Fatal("content digest stayed the same for other title preferences")
	}
}

// The profile that starts a title replaces the ignore-all one in place and
// differs from it only in the one label it lets through. Its own UUID lets the
// Mac's profile list show which of the two it holds.
func TestAppAutoPatchTitleProfileOnlyAddsTheReviewedLabel(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	decode := func(profile Profile, err error) (map[string]any, map[string]any) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		var outer map[string]any
		if err := plist.Unmarshal(profile.Raw, &outer); err != nil {
			t.Fatal(err)
		}
		content, _ := outer["PayloadContent"].([]any)
		delete(outer, "PayloadContent")
		if len(content) != 1+len(appAutoPatchApprovals) {
			t.Fatalf("payloads = %d, want the preferences and %d approvals", len(content), len(appAutoPatchApprovals))
		}
		return outer, content[0].(map[string]any)
	}
	stopped, ignoring := decode(renderAppAutoPatchProfile(true, AppAutoPatchSettings{}, true, limits))
	started, updating := decode(renderAppAutoPatchTitleProfile(true, AppAutoPatchSettings{}, []string{"example"}, limits))
	if stopped["PayloadUUID"] == started["PayloadUUID"] {
		t.Fatal("both profiles have one UUID")
	}
	delete(stopped, "PayloadUUID")
	delete(started, "PayloadUUID")
	if !reflect.DeepEqual(stopped, started) {
		t.Fatalf("the profiles differ beyond their UUID: %+v, %+v", stopped, started)
	}
	if !reflect.DeepEqual(updating["OptionalLabels"], []any{"example"}) || updating["RequiredLabels"] != nil {
		t.Fatalf("labels = %+v / %+v", updating["OptionalLabels"], updating["RequiredLabels"])
	}
	delete(updating, "OptionalLabels")
	if !reflect.DeepEqual(ignoring, updating) {
		t.Fatalf("the settings differ beyond the label: %+v, %+v", ignoring, updating)
	}
}

func TestAppAutoPatchPreferencesDigestDescribesOnlyTheReviewedPayload(t *testing.T) {
	t.Parallel()
	limits, err := LoadLimits()
	if err != nil {
		t.Fatal(err)
	}
	legacyID, legacyProfileUUID, legacyPayloadUUID := profileIdentity(PayloadPreferences)
	for _, ignoreExternalDrives := range []bool{false, true} {
		first, err := renderAppAutoPatchProfile(ignoreExternalDrives, AppAutoPatchSettings{}, false, limits)
		if err != nil {
			t.Fatal(err)
		}
		repeat, err := renderAppAutoPatchProfile(ignoreExternalDrives, AppAutoPatchSettings{}, false, limits)
		if err != nil || !bytes.Equal(first.Raw, repeat.Raw) {
			t.Fatalf("preview bytes are not deterministic: %v", err)
		}
		digest := sha256.Sum256(first.Raw)
		if first.SHA256 != hex.EncodeToString(digest[:]) {
			t.Fatal("preview digest does not describe the generated bytes")
		}
		var profile struct {
			PayloadType       string
			PayloadScope      string
			PayloadIdentifier string
			PayloadUUID       string
			PayloadContent    []map[string]any
		}
		if err := plist.Unmarshal(first.Raw, &profile); err != nil {
			t.Fatal(err)
		}
		if profile.PayloadType != "Configuration" || profile.PayloadScope != "System" || len(profile.PayloadContent) != 1+len(appAutoPatchApprovals) ||
			profile.PayloadIdentifier != "com.brewmdm.third-party-patcher.app-auto-patch.preferences" || profile.PayloadIdentifier == legacyID ||
			profile.PayloadUUID == "" || profile.PayloadUUID == legacyProfileUUID {
			t.Fatalf("unexpected preview profile: %+v", profile)
		}
		payload := profile.PayloadContent[0]
		if payload["PayloadType"] != "xyz.techitout.appAutoPatch" || payload["PayloadIdentifier"] != profile.PayloadIdentifier+".payload" ||
			payload["PayloadUUID"] == nil || payload["PayloadUUID"] == legacyPayloadUUID || payload["PayloadUUID"] == profile.PayloadUUID ||
			payload["IgnoreExternalDrives"] != ignoreExternalDrives || len(payload) != 7 ||
			!reflect.DeepEqual(payload["IgnoredLabels"], []any{"*"}) {
			t.Fatalf("unexpected preview payload: %+v", payload)
		}
	}
}
