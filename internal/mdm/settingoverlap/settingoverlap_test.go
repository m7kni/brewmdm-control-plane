package settingoverlap

import (
	"reflect"
	"testing"
)

func profile(payloads string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>com.example.profile</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000001</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadContent</key><array>` + payloads + `</array>
</dict></plist>`)
}

const lockPolicyPayload = `<dict>
<key>PayloadType</key><string>com.apple.mobiledevice.passwordpolicy</string>
<key>PayloadIdentifier</key><string>com.example.profile.passcode</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000002</string>
<key>PayloadVersion</key><integer>1</integer>
<key>minLength</key><integer>10</integer>
<key>maxInactivity</key><integer>5</integer>
</dict>`

func keys(settings []Setting) []string {
	out := []string{}
	for _, s := range settings {
		out = append(out, s.Canonical+"="+s.Type+" "+s.Key)
	}
	return out
}

// A passcode profile and a passcode declaration set the same Apple setting
// under different keys; both read onto the declaration's setting name, and
// the payload envelope is not a setting.
func TestProfileAndDeclarationShareAppleSetting(t *testing.T) {
	got := keys(ProfileSettings(profile(lockPolicyPayload)))
	want := []string{
		"com.apple.configuration.passcode.settings/MaximumInactivityInMinutes=com.apple.mobiledevice.passwordpolicy maxInactivity",
		"com.apple.configuration.passcode.settings/MinimumLength=com.apple.mobiledevice.passwordpolicy minLength",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("profile settings = %v want %v", got, want)
	}
	declaration := DeclarationSettings("configuration", "com.apple.configuration.passcode.settings", []byte(`{"MinimumLength":8,"RequirePasscode":true}`))
	got = keys(declaration)
	want = []string{
		"com.apple.configuration.passcode.settings/MinimumLength=com.apple.configuration.passcode.settings MinimumLength",
		"com.apple.configuration.passcode.settings/RequirePasscode=com.apple.configuration.passcode.settings RequirePasscode",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("declaration settings = %v want %v", got, want)
	}
	name := "Passcode baseline"
	overlaps := Overlaps([]Payload{
		{Kind: KindDeclaration, ID: "d1", Identifier: "com.example.passcode", Name: &name, Settings: declaration},
		{Kind: KindProfile, ID: "p1", Identifier: "com.example.profile", Settings: ProfileSettings(profile(lockPolicyPayload))},
	})
	if len(overlaps) != 1 || overlaps[0].Setting != "com.apple.configuration.passcode.settings/MinimumLength" {
		t.Fatalf("overlaps = %+v", overlaps)
	}
	sources := overlaps[0].Sources
	if len(sources) != 2 || sources[0] != (Source{Kind: KindDeclaration, ID: "d1", Identifier: "com.example.passcode", Name: &name, Type: "com.apple.configuration.passcode.settings", Key: "MinimumLength"}) ||
		sources[1] != (Source{Kind: KindProfile, ID: "p1", Identifier: "com.example.profile", Type: "com.apple.mobiledevice.passwordpolicy", Key: "minLength"}) {
		t.Fatalf("sources = %+v", sources)
	}
}

// The retired software update restriction keys and the nested deferral key of
// the settings declaration are one setting; two restriction keys for one
// deferral in one profile are one source, not an overlap with itself.
func TestSoftwareUpdateDeferralsMapAcrossFamilies(t *testing.T) {
	restrictions := profile(`<dict>
<key>PayloadType</key><string>com.apple.applicationaccess</string>
<key>PayloadIdentifier</key><string>com.example.profile.restrictions</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000003</string>
<key>PayloadVersion</key><integer>1</integer>
<key>forceDelayedMajorSoftwareUpdates</key><true/>
<key>enforcedSoftwareUpdateMajorOSDeferredInstallDelay</key><integer>30</integer>
<key>allowCamera</key><false/>
</dict>`)
	declaration := DeclarationSettings("configuration", "com.apple.configuration.softwareupdate.settings", []byte(`{"Deferrals":{"MajorPeriodInDays":14},"Notifications":true}`))
	overlaps := Overlaps([]Payload{
		{Kind: KindProfile, ID: "p1", Identifier: "com.example.profile", Settings: ProfileSettings(restrictions)},
		{Kind: KindDeclaration, ID: "d1", Identifier: "com.example.su", Settings: declaration},
	})
	if len(overlaps) != 1 || overlaps[0].Setting != "com.apple.configuration.softwareupdate.settings/Deferrals.MajorPeriodInDays" || len(overlaps[0].Sources) != 2 {
		t.Fatalf("overlaps = %+v", overlaps)
	}
	if overlaps[0].Sources[0].Key != "Deferrals.MajorPeriodInDays" || overlaps[0].Sources[1].Type != "com.apple.applicationaccess" {
		t.Fatalf("sources = %+v", overlaps[0].Sources)
	}
}

// Two profiles of one payload type setting one key overlap; certificates and
// other side-by-side payload types, and keys set by only one payload, do not.
func TestSameTypeProfilesOverlapButIndependentPayloadsDoNot(t *testing.T) {
	camera := func(id string) []byte {
		return profile(`<dict>
<key>PayloadType</key><string>com.apple.applicationaccess</string>
<key>PayloadIdentifier</key><string>` + id + `</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000004</string>
<key>PayloadVersion</key><integer>1</integer>
<key>allowCamera</key><false/>
</dict><dict>
<key>PayloadType</key><string>com.apple.security.root</string>
<key>PayloadIdentifier</key><string>` + id + `.root</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000005</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadContent</key><data>AA==</data>
</dict>`)
	}
	overlaps := Overlaps([]Payload{
		{Kind: KindProfile, ID: "p1", Identifier: "com.example.one", Settings: ProfileSettings(camera("com.example.one.r"))},
		{Kind: KindProfile, ID: "p2", Identifier: "com.example.two", Settings: ProfileSettings(camera("com.example.two.r"))},
		{Kind: KindProfile, ID: "p3", Identifier: "com.example.passcode", Settings: ProfileSettings(profile(lockPolicyPayload))},
	})
	if len(overlaps) != 1 || overlaps[0].Setting != "com.apple.applicationaccess/allowCamera" || len(overlaps[0].Sources) != 2 || overlaps[0].Sources[0].ID != "p1" || overlaps[0].Sources[1].ID != "p2" {
		t.Fatalf("overlaps = %+v", overlaps)
	}
}

// A key Apple's schema does not define is operator-authored text: it is
// neither compared nor named, in a declaration or a profile.
func TestKeysAppleDoesNotDefineAreNotNamed(t *testing.T) {
	if got := DeclarationSettings("configuration", "com.apple.configuration.passcode.settings", []byte(`{"private-value":"x","MinimumLength":6}`)); len(got) != 1 || got[0].Key != "MinimumLength" {
		t.Fatalf("declaration settings = %v", keys(got))
	}
	custom := profile(`<dict>
<key>PayloadType</key><string>com.example.app</string>
<key>PayloadIdentifier</key><string>com.example.custom</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000006</string>
<key>PayloadVersion</key><integer>1</integer>
<key>HomePage</key><string>https://example.test</string>
</dict>`)
	if got := ProfileSettings(custom); len(got) != 0 {
		t.Fatalf("custom preference settings = %v", keys(got))
	}
}

// Only settings declarations take part: an account or legacy profile
// declaration, a non-configuration class or a payload that is not an object
// sets nothing here.
func TestOnlySettingsDeclarationsTakePart(t *testing.T) {
	for _, c := range []struct{ class, kind, payload string }{
		{"configuration", "com.apple.configuration.account.mail", `{"UserIdentityName":"x"}`},
		{"configuration", "com.apple.configuration.legacy", `{"ProfileURL":"https://example.test/p"}`},
		{"activation", "com.apple.activation.simple", `{"StandardConfigurations":["a"]}`},
		{"configuration", "com.apple.configuration.passcode.settings", `["MinimumLength"]`},
	} {
		if got := DeclarationSettings(c.class, c.kind, []byte(c.payload)); len(got) != 0 {
			t.Fatalf("%s %s set %v", c.class, c.kind, keys(got))
		}
	}
}

// Two settings declarations of one type that set one key overlap, whichever
// way they reach the device; a key only one sets does not.
func TestTwoDeclarationsSettingOneKeyOverlap(t *testing.T) {
	one := DeclarationSettings("configuration", "com.apple.configuration.passcode.settings", []byte(`{"MinimumLength":8,"MaximumInactivityInMinutes":2}`))
	two := DeclarationSettings("configuration", "com.apple.configuration.passcode.settings", []byte(`{"MinimumLength":12}`))
	overlaps := Overlaps([]Payload{
		{Kind: KindDeclaration, ID: "d1", Identifier: "com.example.one", Settings: one},
		{Kind: KindDeclaration, ID: "d2", Identifier: "com.example.two", Settings: two},
	})
	if len(overlaps) != 1 || overlaps[0].Setting != "com.apple.configuration.passcode.settings/MinimumLength" || len(overlaps[0].Sources) != 2 || overlaps[0].Sources[0].ID != "d1" || overlaps[0].Sources[1].ID != "d2" {
		t.Fatalf("overlaps = %+v", overlaps)
	}
}

func customPayload(payloadType, body string) string {
	return `<dict>
<key>PayloadType</key><string>` + payloadType + `</string>
<key>PayloadIdentifier</key><string>com.example.coverage</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000007</string>
<key>PayloadVersion</key><integer>1</integer>
` + body + `
</dict>`
}

// A read says what it does not cover, so a caller never reports "no overlap"
// for a payload whose settings were not, or not all, compared.
// A payload with managed preference domains says so, and a custom domain or a
// payload of any other type does not.
func TestReadSaysWhenItHoldsPreferenceDomains(t *testing.T) {
	domains := ReadProfile(profile(customPayload("com.apple.ManagedClient.preferences", "<key>PayloadContent</key><dict><key>com.apple.screensaver</key><dict/></dict>")))
	if !domains.Domains {
		t.Errorf("managed preferences: %+v", domains)
	}
	for name, raw := range map[string][]byte{
		"custom domain": profile(customPayload("com.example.app", "<key>HomePage</key><string>x</string>")),
		"passcode":      profile(lockPolicyPayload),
	} {
		if ReadProfile(raw).Domains {
			t.Errorf("%s reports preference domains", name)
		}
	}
}

func TestIntelligenceAppSettingsOverlapOnlyOnMatchingLeaf(t *testing.T) {
	const intelligence = "com.apple.configuration.intelligence.settings"
	restrictions := ProfileSettings(profile(customPayload(restrictionsProfile, `<key>allowMailSummary</key><false/>`)))
	declaration := ReadDeclaration("configuration", intelligence, []byte(`{"Apps":{"Calendar":{"AllowNaturalLanguageEditing":false},"Mail":{"AllowSummary":true}}}`))
	other := DeclarationSettings("configuration", intelligence, []byte(`{"Apps":{"Mail":{"AllowSmartReplies":false}}}`))
	if declaration.Skipped || len(declaration.Settings) != 2 {
		t.Fatalf("Apple's nested settings were not compared: %+v", declaration)
	}
	got := Overlaps([]Payload{
		{Kind: KindProfile, ID: "profile", Settings: restrictions},
		{Kind: KindDeclaration, ID: "declaration", Settings: declaration.Settings},
		{Kind: KindDeclaration, ID: "other", Settings: other},
	})
	if len(got) != 1 || got[0].Setting != intelligence+"/Apps.Mail.AllowSummary" || len(got[0].Sources) != 2 ||
		got[0].Sources[0].ID != "declaration" || got[0].Sources[0].Key != "Apps.Mail.AllowSummary" ||
		got[0].Sources[1].ID != "profile" || got[0].Sources[1].Key != "allowMailSummary" {
		t.Fatalf("overlaps = %+v, want just the two sources for Mail summary", got)
	}
}

func TestReadStatesItsCoverage(t *testing.T) {
	const deviceLock, updates = "com.apple.configuration.passcode.settings", "com.apple.configuration.softwareupdate.settings"
	for _, c := range []struct {
		name            string
		read            Read
		settings        int
		skipped, opaque bool
	}{
		{"whole settings declaration", ReadDeclaration("configuration", deviceLock, []byte(`{"MinimumLength":8,"CustomRegex":{"Regex":"x"}}`)), 2, false, false},
		{"empty settings declaration", ReadDeclaration("configuration", deviceLock, []byte(`{}`)), 0, false, false},
		{"key Apple does not define", ReadDeclaration("configuration", deviceLock, []byte(`{"MinimumLength":8,"private":1}`)), 1, true, false},
		{"mapped dictionary, all leaves mapped", ReadDeclaration("configuration", updates, []byte(`{"Deferrals":{"MajorPeriodInDays":14}}`)), 1, false, false},
		{"mapped dictionary with another leaf", ReadDeclaration("configuration", updates, []byte(`{"Deferrals":{"MajorPeriodInDays":14,"Other":1}}`)), 1, true, false},
		{"mapped dictionary that is not one", ReadDeclaration("configuration", updates, []byte(`{"Deferrals":3}`)), 0, true, false},
		{"instance declaration", ReadDeclaration("configuration", "com.apple.configuration.account.mail", []byte(`{"HostName":"x"}`)), 0, false, false},
		{"legacy profile declaration", ReadDeclaration("configuration", "com.apple.configuration.legacy", []byte(`{"ProfileURL":"https://example.test/p"}`)), 0, false, true},
		{"interactive legacy declaration", ReadDeclaration("configuration", "com.apple.configuration.legacy.interactive", []byte(`{}`)), 0, false, true},
		{"declaration that is not an object", ReadDeclaration("configuration", deviceLock, []byte(`[]`)), 0, false, true},
		{"whole profile", ReadProfile(profile(lockPolicyPayload)), 2, false, false},
		{"custom domain only", ReadProfile(profile(customPayload("com.example.app", "<key>HomePage</key><string>x</string>"))), 0, true, false},
		{"custom domain beside a passcode", ReadProfile(profile(lockPolicyPayload + customPayload("com.example.app", "<key>HomePage</key><string>x</string>"))), 2, true, false},
		{"preference domains", ReadProfile(profile(customPayload("com.apple.ManagedClient.preferences", "<key>PayloadContent</key><dict><key>com.example.app</key><dict/></dict>"))), 1, true, false},
		{"side by side payload only", ReadProfile(profile(customPayload("com.apple.wifi.managed", "<key>SSID_STR</key><string>x</string>"))), 0, false, false},
		{"not a profile", ReadProfile([]byte("private")), 0, false, true},
		{"encrypted profile", ReadProfile([]byte(`<?xml version="1.0"?><plist version="1.0"><dict><key>EncryptedPayloadContent</key><data>AA==</data></dict></plist>`)), 0, false, true},
	} {
		if len(c.read.Settings) != c.settings || c.read.Skipped != c.skipped || c.read.Opaque != c.opaque {
			t.Errorf("%s: settings %v skipped %t opaque %t, want %d %t %t", c.name, keys(c.read.Settings), c.read.Skipped, c.read.Opaque, c.settings, c.skipped, c.opaque)
		}
	}
}

func notificationProfile(app string) Read {
	return ReadProfile(profile(`<dict>
<key>PayloadType</key><string>com.apple.notificationsettings</string>
<key>PayloadIdentifier</key><string>com.example.notifications</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000009</string>
<key>PayloadVersion</key><integer>1</integer>
<key>NotificationSettings</key><array><dict><key>BundleIdentifier</key><string>` + app + `</string></dict></array>
</dict>`))
}

// Apple allows one notifications payload on an iPhone or iPad and several on a
// Mac, so only iOS has a clash.
func TestSingleCopyClashesFollowThePlatform(t *testing.T) {
	first, second := notificationProfile("com.example.one"), notificationProfile("com.example.two")
	payloads := []Payload{
		{Kind: KindProfile, ID: "p2", Identifier: "com.example.second", PayloadTypes: second.PayloadTypes},
		{Kind: KindProfile, ID: "p1", Identifier: "com.example.first", PayloadTypes: first.PayloadTypes},
		{Kind: KindProfile, ID: "p3", Identifier: "com.example.passcode", PayloadTypes: ReadProfile(profile(lockPolicyPayload)).PayloadTypes},
	}
	want := []Clash{{PayloadType: "com.apple.notificationsettings", Sources: []ClashSource{
		{Kind: KindProfile, ID: "p1", Identifier: "com.example.first"},
		{Kind: KindProfile, ID: "p2", Identifier: "com.example.second"},
	}}}
	if got := SingleCopyClashes("ios", payloads); !reflect.DeepEqual(got, want) {
		t.Fatalf("iOS clashes = %+v want %+v", got, want)
	}
	if got := SingleCopyClashes("macos", payloads); len(got) != 0 {
		t.Fatalf("macOS clashes = %+v want none", got)
	}
	if got := SingleCopyClashes("ios", payloads[1:]); len(got) != 0 {
		t.Fatalf("one copy clashes = %+v", got)
	}
}

// Where only one of the profiles installs, their settings are not said to
// combine; a setting a declaration also sets is still an overlap.
func TestWithoutClashesDropsOnlySettingsBetweenTheClashingProfiles(t *testing.T) {
	source := func(kind, id, payloadType string) Source { return Source{Kind: kind, ID: id, Type: payloadType} }
	clashing := Overlap{Setting: "between", Sources: []Source{source(KindProfile, "a", "com.apple.app.lock"), source(KindProfile, "b", "com.apple.app.lock")}}
	mixed := Overlap{Setting: "declared", Sources: []Source{source(KindDeclaration, "d", "com.apple.app.lock"), source(KindProfile, "a", "com.apple.app.lock")}}
	got := WithoutClashes([]Overlap{clashing, mixed}, []Clash{{PayloadType: "com.apple.app.lock"}})
	if !reflect.DeepEqual(got, []Overlap{mixed}) {
		t.Fatalf("overlaps = %+v", got)
	}
}

func TestDraftOverlapUsesOnlyKnownSettingNames(t *testing.T) {
	draft := DraftPayload(true, "com.example.profile", "com.apple.mobiledevice.passwordpolicy", []string{"minLength", "custom-value"})
	other := DraftPayload(false, "com.example.other", "com.apple.configuration.passcode.settings", []string{"MinimumLength"})
	other.ID = "other"
	if got := Overlaps([]Payload{draft, other}); len(draft.Settings) != 1 || len(got) != 1 || got[0].Setting != "com.apple.configuration.passcode.settings/MinimumLength" {
		t.Fatalf("draft overlap: %+v, %+v", draft, got)
	}
}

func TestDraftNestedKeysMatchOnlyTheSameSetting(t *testing.T) {
	draft := DraftPayload(false, "example.update", softwareUpdateDeclaration, []string{"RapidSecurityResponse.Enable", "RapidSecurityResponse.NotAnAppleKey"})
	assigned := DraftPayload(true, "example.restrictions", restrictionsProfile, []string{"allowRapidSecurityResponseInstallation"})
	assigned.ID = "assigned"
	got := Overlaps([]Payload{draft, assigned})
	if len(draft.Settings) != 1 || len(got) != 1 || got[0].Setting != softwareUpdateDeclaration+"/RapidSecurityResponse.Enable" {
		t.Fatalf("nested draft did not match its profile alias: %+v", draft.Settings)
	}
	assigned.Settings = DeclarationSettings("configuration", softwareUpdateDeclaration, []byte(`{"RapidSecurityResponse":{"EnableRollback":true}}`))
	if len(Overlaps([]Payload{draft, assigned})) != 0 {
		t.Fatal("a sibling key is not the same setting")
	}
}
