package builderread

import (
	"bytes"
	"encoding/json"
	"github.com/micromdm/plist"
	"testing"
)

func TestProfileComparisonRedactsBothSides(t *testing.T) {
	profile := func(name string) []byte {
		raw, err := plist.Marshal(map[string]any{"PayloadContent": []any{map[string]any{"PayloadType": "com.apple.wifi.managed", "SSID_STR": "Public " + name, "Password": "secret " + name, "Synthetic": "unknown " + name}}})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for _, values := range []bool{false, true} {
		rows, truncated, err := profileChanges(profile("old"), profile("new"), values, 4096)
		raw, _ := json.Marshal(rows)
		if err != nil || truncated || len(rows) != 3 || bytes.Contains(raw, []byte("secret")) || bytes.Contains(raw, []byte("unknown")) || bytes.Contains(raw, []byte("Synthetic")) || bytes.Contains(raw, []byte("Public old")) != values || bytes.Contains(raw, []byte("Public new")) != values || !bytes.Contains(raw, []byte("Password")) {
			t.Fatalf("values %t changes %s error %v", values, raw, err)
		}
	}
}

func TestConfiguredProfileValuesUseMatchingUnitsAndPolarity(t *testing.T) {
	const passcode = "com.apple.mobiledevice.passwordpolicy"
	const restrictions = "com.apple.applicationaccess"
	for _, tt := range []struct {
		kind, key          string
		value              any
		wantKey, wantValue string
	}{
		{passcode, "allowSimple", false, "RequireComplexPasscode", "true"},
		{passcode, "allowSimple", true, "RequireComplexPasscode", "false"},
		{passcode, "forcePIN", true, "RequirePasscode", "true"},
		{passcode, "minLength", 12, "MinimumLength", "12"},
		{restrictions, "safariForceFraudWarning", true, "AllowDisablingFraudWarning", "false"},
		{restrictions, "safariForceFraudWarning", false, "AllowDisablingFraudWarning", "true"},
		{restrictions, "forceDelayedSoftwareUpdates", true, "forceDelayedSoftwareUpdates", "true"},
		{restrictions, "forceDelayedMajorSoftwareUpdates", false, "forceDelayedMajorSoftwareUpdates", "false"},
		{restrictions, "forceDelayedAppSoftwareUpdates", true, "forceDelayedAppSoftwareUpdates", "true"},
		{restrictions, "enforcedSoftwareUpdateMajorOSDeferredInstallDelay", 7, "Deferrals.MajorPeriodInDays", "7"},
	} {
		raw, err := plist.Marshal(map[string]any{"PayloadContent": []any{map[string]any{"PayloadType": tt.kind, tt.key: tt.value}}})
		if err != nil {
			t.Fatal(err)
		}
		got, partial := ConfiguredSettings(true, "", raw)
		if partial || len(got) != 1 || got[0].Key != tt.wantKey || string(got[0].Value) != tt.wantValue || got[0].Masked {
			t.Errorf("profile %s=%v: want %s=%s, got %+v partial=%v", tt.key, tt.value, tt.wantKey, tt.wantValue, got, partial)
		}
		// History describes the original key and value, not its declaration alias.
		original, err := profileSettings(raw)
		want, _ := json.Marshal(tt.value)
		if err != nil || !bytes.Equal(original[tt.kind+"."+tt.key].value, want) {
			t.Errorf("raw profile %s changed", tt.key)
		}
	}
}
