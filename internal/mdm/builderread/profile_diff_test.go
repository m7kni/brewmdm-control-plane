package builderread

import (
	"bytes"
	"encoding/json"
	"github.com/micromdm/plist"
	"strings"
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

func TestProfileDiffKeepsRepeatedPayloadIdentity(t *testing.T) {
	const one = "0b1a26b6-0000-4000-8000-000000000001"
	const two = "0b1a26b6-0000-4000-8000-000000000002"
	const three = "0b1a26b6-0000-4000-8000-000000000003"
	wifi := func(id, name string) map[string]any {
		return map[string]any{"PayloadType": "com.apple.wifi.managed", "PayloadUUID": id, "SSID_STR": name, "Password": "hidden " + name, "Unclassified": "opaque " + name}
	}
	profile := func(rows ...map[string]any) []byte {
		t.Helper()
		data, err := plist.Marshal(map[string]any{"PayloadContent": rows})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	a, b, c := wifi(one, "First"), wifi(two, "Second"), wifi(three, "Third")
	for _, tc := range []struct {
		name          string
		before, after []byte
		change        string
		from, to      string
	}{
		{"reorder", profile(a, b), profile(b, a), "", "", ""},
		{"insert", profile(a, b), profile(c, a, b), "added", "", "Third"},
		{"single to repeated", profile(a), profile(c, a), "added", "", "Third"},
		{"remove", profile(a, b), profile(b), "removed", "First", ""},
		{"reorder and edit", profile(a, b), profile(wifi(two, "Second edited"), a), "changed", "Second", "Second edited"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, values := range []bool{true, false} {
				changes, truncated, err := profileChanges(tc.before, tc.after, values, 8192)
				if err != nil || truncated {
					t.Fatalf("read: %v, truncated=%t", err, truncated)
				}
				data, _ := json.Marshal(changes)
				for _, unsafe := range []string{one, two, three, "opaque", "Unclassified", "hidden"} {
					if bytes.Contains(data, []byte(unsafe)) {
						t.Fatalf("comparison disclosed %s", unsafe)
					}
				}
				want := 3
				if tc.change == "" {
					want = 0
				}
				if len(changes) != want {
					t.Fatalf("expected %d changes, got %d", want, len(changes))
				}
				for _, row := range changes {
					if row.Change.Change != tc.change {
						t.Fatalf("unexpected change %s", row.Change.Change)
					}
					if !values || !strings.HasSuffix(row.Path, ".SSID_STR") {
						if !row.Masked || len(row.From)+len(row.To) > 0 {
							t.Fatal("private value visible")
						}
						continue
					}
					for _, item := range []struct {
						raw  json.RawMessage
						want string
					}{{row.From, tc.from}, {row.To, tc.to}} {
						if item.want == "" && len(item.raw) == 0 {
							continue
						}
						var name string
						if json.Unmarshal(item.raw, &name) != nil || name != item.want {
							t.Errorf("mismatched payload, expected %s", item.want)
						}
					}
				}
			}
		})
	}
}
