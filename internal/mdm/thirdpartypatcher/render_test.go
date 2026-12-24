package thirdpartypatcher

import (
	"bytes"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/custompref"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

// everything uses every title mode and both optional payloads.
func everything(t *testing.T) (*Release, Limits, Settings) {
	t.Helper()
	release, limits := fixture(t)
	days := int64(5)
	settings := Preset(release)
	settings.Titles = []Title{title("firefox", InstallUpdate), {Label: "zoom", ManagedBy: ManagedByPatcher, Install: InstallRequire, DelayDays: &days}, title("slack", InstallOffer), {Label: "nudge", ManagedBy: ManagedByOther}}
	settings.AvailableSoftwareAccess = true
	for key, value := range map[string]any{"ShowMenuBarApp": true, "SwiftDialogEnabled": true, "ApplyDialogSize": "compact", "MonthlyPatchingCadenceEnabled": true, "CompanyName": "Organisation", "SupportTeamName": "Help desk", "SupportTeamEmail": "help@example.test", "IgnoreAppsInHomeFolder": false} {
		settings.Values[key] = value
	}
	canonical, issues := Canonicalise(release, settings, limits)
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	if blocking := codes(Review(release, canonical), SeverityBlocking); len(blocking) != 0 {
		t.Fatal(blocking)
	}
	return release, limits, canonical
}

type parsed struct {
	Envelope map[string]any
	Payload  map[string]any
}

func parse(t *testing.T, raw []byte) parsed {
	t.Helper()
	var envelope map[string]any
	if err := plist.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	content := envelope["PayloadContent"].([]any)
	if len(content) != 1 {
		t.Fatalf("profile has %d payloads", len(content))
	}
	return parsed{Envelope: envelope, Payload: content[0].(map[string]any)}
}

func byPayload(t *testing.T, rendered Rendered, payload Payload) Profile {
	t.Helper()
	index := slices.IndexFunc(rendered.Profiles, func(profile Profile) bool { return profile.Payload == payload })
	if index < 0 {
		t.Fatalf("no %s profile", payload)
	}
	return rendered.Profiles[index]
}

// The parsed preferences hold exactly the names the release reads, with the
// types it reads, and nothing upstream's example shows as a sample.
func TestRenderedPreferencesMatchThePinnedKeysValuesAndTypes(t *testing.T) {
	release, limits, settings := everything(t)
	rendered, err := Render(release, settings, limits)
	if err != nil {
		t.Fatal(err)
	}
	preferences := byPayload(t, rendered, PayloadPreferences)
	payload := parse(t, preferences.Raw).Payload
	if payload["PayloadType"] != PreferenceDomain {
		t.Fatalf("payload type = %v", payload["PayloadType"])
	}
	omitted := map[string]string{}
	for _, omission := range rendered.Omissions {
		if omission.Reason == "" {
			t.Errorf("%s is omitted with no reason", omission.Key)
		}
		omitted[omission.Key] = omission.Reason
	}
	for key, value := range payload {
		if strings.HasPrefix(key, "Payload") {
			continue
		}
		pinned, found := release.Key(key)
		if !found || !release.Reads(key) {
			t.Errorf("%s is not read by the release", key)
		}
		if got := propertyType(value); got != pinned.Type {
			t.Errorf("%s is a %s, and the release reads a %s", key, got, pinned.Type)
		}
		if _, both := omitted[key]; both {
			t.Errorf("%s is both written and omitted", key)
		}
	}
	for _, key := range release.Keys {
		_, written := payload[key.Name]
		_, explained := omitted[key.Name]
		if key.Name != "PayloadType" && !strings.HasPrefix(key.Name, "Payload") && written == explained {
			t.Errorf("%s: written %v, omission explained %v", key.Name, written, explained)
		}
	}
	for key, want := range map[string]any{
		"RequiredLabels": "zoom", "OptionalLabels": "slack", "IgnoredLabels": "nudge", "UpdateDelayOverrides": "zoom:5",
		"InstallomatorLabelsDisable": true, "PatchingWeekday": uint64(3), "ConvertAppsInHomeFolder": false, "SupportTeamName": "Help desk", "DeferralTimerFocus": uint64(60),
	} {
		if !reflect.DeepEqual(payload[key], want) {
			t.Errorf("%s = %#v, want %#v", key, payload[key], want)
		}
	}
	for _, sample := range []string{"company.com", "555-555", "IT Support Team", "Patcher Corp", "longURL", "Intune"} {
		if bytes.Contains(preferences.Raw, []byte(sample)) {
			t.Errorf("the profile carries upstream's sample %q", sample)
		}
	}
}

// Each optional payload keeps the pinned example's own setting member exactly,
// the designated requirement included, and none of its identities.
func TestOptionalPayloadsKeepTheExampleSettingsAndReplaceItsIdentity(t *testing.T) {
	release, limits, settings := everything(t)
	rendered, err := Render(release, settings, limits)
	if err != nil {
		t.Fatal(err)
	}
	uuids := regexp.MustCompile(`[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}`)
	for _, tc := range []struct {
		payload Payload
		example []byte
		member  string
	}{{PayloadNotifier, release.notifier, "NotificationSettings"}, {PayloadAccess, release.access, "Services"}} {
		profile := byPayload(t, rendered, tc.payload)
		got, want := parse(t, profile.Raw), parse(t, tc.example)
		if tc.payload == PayloadNotifier {
			// The one reviewed difference: Apple defines these for iOS only.
			settings := want.Payload[tc.member].([]any)[0].(map[string]any)
			for _, key := range []string{"GroupingType", "PreviewType"} {
				if _, found := settings[key]; !found {
					t.Fatalf("the example no longer has %s", key)
				}
				delete(settings, key)
				if !slices.ContainsFunc(rendered.Omissions, func(omission Omission) bool { return omission.Key == key && omission.Reason != "" }) {
					t.Errorf("the dropped %s is not explained", key)
				}
			}
		}
		if got.Payload["PayloadType"] != want.Payload["PayloadType"] || !reflect.DeepEqual(got.Payload[tc.member], want.Payload[tc.member]) {
			t.Errorf("%s differs from the pinned example", tc.payload)
		}
		for key := range want.Payload {
			if !strings.HasPrefix(key, "Payload") && key != tc.member {
				t.Errorf("the example has %s and the profile does not", key)
			}
		}
		for _, sample := range uuids.FindAllString(string(tc.example), -1) {
			if bytes.Contains(bytes.ToLower(profile.Raw), bytes.ToLower([]byte(sample))) {
				t.Errorf("%s copies the sample identity %s", tc.payload, sample)
			}
		}
		if len(profile.Access) == 0 || profile.Applies == "" {
			t.Errorf("%s does not say what it grants and when it applies", tc.payload)
		}
	}
	access := parse(t, byPayload(t, rendered, PayloadAccess).Raw).Payload
	services := access["Services"].(map[string]any)
	if len(services) != 1 {
		t.Fatalf("the profile grants %d services", len(services))
	}
	entry := services["SystemPolicyAppBundles"].([]any)[0].(map[string]any)
	const requirement = `identifier "com.gilburns.AvailableSoftware" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = G4MQ57TVLE`
	if entry["CodeRequirement"] != requirement || entry["Identifier"] != "com.gilburns.AvailableSoftware" || entry["Authorization"] != "Allow" {
		t.Fatalf("grant = %v", entry)
	}
}

// General authors cannot compete with the domain in the actual rendered bytes,
// even after replacing the identifiers or using Apple's preferences wrapper.
func TestRenderedPreferenceDomainIsReservedAtAuthoring(t *testing.T) {
	release, limits, settings := everything(t)
	rendered, err := Render(release, settings, limits)
	if err != nil {
		t.Fatal(err)
	}
	profile := parse(t, byPayload(t, rendered, PayloadPreferences).Raw)
	domain := profile.Payload["PayloadType"].(string)
	const identifier = "com.example.preferences"
	profile.Envelope["PayloadIdentifier"] = identifier
	profile.Payload["PayloadIdentifier"] = identifier + ".payload"

	custom, err := custompref.New()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := custom.Build(custompref.Request{
		ProfileIdentifier: identifier, DisplayName: "Example preferences", Domain: domain,
		Values: map[string]custompref.Value{"Enabled": {Kind: custompref.KindBool, Bool: true}},
	}); !errors.Is(err, custompref.ErrReservedDomain) {
		t.Errorf("custom preference authoring for %s: got %v, want reserved domain", domain, err)
	}

	validator, err := profiles.NewValidator(limits.ProfileBytes)
	if err != nil {
		t.Fatal(err)
	}
	target := schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}
	check := func(name string) {
		t.Helper()
		raw, err := plist.Marshal(profile.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validator.Validate(raw, target); err != nil {
			t.Errorf("%s: stored profile must remain valid: %v", name, err)
		}
		if _, err := validator.ValidateForLayer(raw); !errors.Is(err, profiles.ErrInvalidProfile) {
			t.Errorf("%s: profile layer authoring for %s: got %v, want invalid profile", name, domain, err)
		}
	}
	check("direct payload")

	values := map[string]any{}
	for key, value := range profile.Payload {
		if !schema.IsProfileEnvelopeKey(key) {
			values[key] = value
			delete(profile.Payload, key)
		}
	}
	profile.Payload["PayloadType"] = "com.apple.ManagedClient.preferences"
	for _, mode := range []string{"Forced", "Set-Once"} {
		profile.Payload["PayloadContent"] = map[string]any{
			domain: map[string]any{mode: []any{map[string]any{"mcx_preference_settings": values}}},
		}
		check("managed preferences wrapper: " + mode)
	}
}

// The optional payloads are there only when a setting uses them.
func TestOptionalPayloadsApplyOnlyWhenUsed(t *testing.T) {
	release, limits := fixture(t)
	for name, tc := range map[string]struct {
		change           func(*Settings)
		notifier, access bool
	}{
		"the preset":              {func(*Settings) {}, true, false},
		"no notifier profile":     {func(s *Settings) { s.NotifierProfile = false }, false, false},
		"nothing runs it":         {func(s *Settings) { s.Values["ApplyDialogSize"], s.Values["QuietApplyNotifications"] = "compact", false }, false, false},
		"a silent install does":   {func(s *Settings) { s.Values["ApplyDialogSize"] = "compact" }, true, false},
		"an offer without access": {func(s *Settings) { s.Titles[0].Install = InstallOffer }, true, false},
		"an offer with access":    {func(s *Settings) { s.Titles[0].Install, s.AvailableSoftwareAccess = InstallOffer, true }, true, true},
		"access without an offer": {func(s *Settings) { s.AvailableSoftwareAccess = true }, true, false},
	} {
		settings := usable(release)
		tc.change(&settings)
		canonical, issues := Canonicalise(release, settings, limits)
		if len(issues) != 0 {
			t.Fatalf("%s: %v", name, issues)
		}
		rendered, err := Render(release, canonical, limits)
		if err != nil {
			t.Fatal(err)
		}
		for payload, want := range map[Payload]bool{PayloadNotifier: tc.notifier, PayloadAccess: tc.access} {
			profile := byPayload(t, rendered, payload)
			if profile.Included != want || (profile.Raw != nil) != want || (profile.SHA256 != "") != want {
				t.Errorf("%s: %s included = %v, want %v", name, payload, profile.Included, want)
			}
		}
	}
}

// The identities are BrewMDM's own, stable across settings, distinct, and no
// other profile route may use them. The existing profile validator accepts all
// three payloads.
func TestProfileIdentitiesAreStableReservedAndValid(t *testing.T) {
	release, limits, settings := everything(t)
	first, err := Render(release, settings, limits)
	if err != nil {
		t.Fatal(err)
	}
	settings.Values["AppTitle"] = "Another title"
	second, err := Render(release, settings, limits)
	if err != nil {
		t.Fatal(err)
	}
	validator, err := profiles.NewValidator(limits.ProfileBytes)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[any]bool{}
	for index, profile := range first.Profiles {
		a, b := parse(t, profile.Raw), parse(t, second.Profiles[index].Raw)
		for _, key := range []string{"PayloadIdentifier", "PayloadUUID"} {
			if a.Envelope[key] != b.Envelope[key] || a.Payload[key] != b.Payload[key] {
				t.Errorf("%s %s changes between revisions", profile.Payload, key)
			}
			for _, value := range []any{a.Envelope[key], a.Payload[key]} {
				if seen[value] {
					t.Errorf("%v is used twice", value)
				}
				seen[value] = true
			}
		}
		if !strings.HasPrefix(profile.Identifier, profiles.ThirdPartyPatcherIdentifierPrefix) {
			t.Errorf("%s is outside the reserved namespace", profile.Identifier)
		}
		if _, err := validator.Validate(profile.Raw, schema.Target{OS: "macOS", OSVersion: "27.0", Channel: "device", Enrollment: "device", Scope: "system"}); err != nil {
			t.Errorf("%s is not a valid profile: %v", profile.Payload, err)
		}
		if _, err := validator.ValidateForLayer(profile.Raw); err == nil {
			t.Errorf("a layered upload may claim %s", profile.Identifier)
		}
	}
	if first.Profiles[0].SHA256 == second.Profiles[0].SHA256 || first.Profiles[1].SHA256 != second.Profiles[1].SHA256 {
		t.Error("a preference change must change the preferences profile alone")
	}
}

// An example with a setting nobody reviewed is refused, never passed through.
func TestAnUnreviewedExampleIsRefused(t *testing.T) {
	release, limits, settings := everything(t)
	altered := *release
	altered.access = bytes.Replace(release.access, []byte("<key>Services</key>"), []byte("<key>Extra</key><true/><key>Services</key>"), 1)
	if _, err := Render(&altered, settings, limits); err == nil {
		t.Fatal("an unreviewed example member was rendered")
	}
}
