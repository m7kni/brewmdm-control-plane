package profiles

import (
	"strings"
	"testing"
)

func TestFromSettingsForm(t *testing.T) {
	const payload = `<dict><key>PayloadType</key><string>com.apple.dock</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>com.example.form.dock</string><key>PayloadUUID</key><string>22222222-2222-4222-8222-222222222222</string><key>autohide</key><true/></dict>`
	profile := func(extra, content string) string {
		return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer><key>PayloadScope</key><string>System</string><key>PayloadIdentifier</key><string>com.example.form</string><key>PayloadUUID</key><string>11111111-1111-4111-8111-111111111111</string><key>PayloadDisplayName</key><string>Dock</string>` + extra + `<key>PayloadContent</key><array>` + content + `</array></dict></plist>`
	}
	second := strings.NewReplacer("com.example.form.dock", "com.example.form.finder", "com.apple.dock", "com.apple.finder", "22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333").Replace(payload)
	for name, test := range map[string]struct {
		raw  string
		want bool
	}{
		"one documented payload": {profile("", payload), true},
		"two payloads":           {profile("", payload+second), false},
		"another profile key":    {profile("<key>PayloadRemovalDisallowed</key><true/>", payload), false},
		"third-party domain":     {profile("", strings.Replace(payload, "com.apple.dock", "com.example.tool", 1)), false},
		"managed preferences":    {profile("", strings.Replace(payload, "com.apple.dock", managedPreferencesType, 1)), false},
		"login scripts":          {profile("", strings.Replace(payload, "com.apple.dock", "com.apple.mcxloginscripts", 1)), false},
		"not a profile":          {"<plist/>", false},
	} {
		if got := FromSettingsForm([]byte(test.raw)); got != test.want {
			t.Errorf("%s: FromSettingsForm() = %t, want %t", name, got, test.want)
		}
	}
}
