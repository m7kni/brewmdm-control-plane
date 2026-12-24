package observation

import (
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func limitsForTest() Limits {
	limits, err := LimitsV1()
	if err != nil {
		panic(err)
	}
	return limits
}

func TestCompareVersionsNeedsTheSameDottedIntegerShape(t *testing.T) {
	for _, test := range []struct {
		left, right string
		want        int
	}{
		{"1.2.3", "1.2.3", 0}, {"1.2.10", "1.2.9", 1}, {"1.2.3", "1.3.0", -1}, {"2", "10", -1},
		{"1.2", "1.2.0", 2}, {"1.2.3b", "1.2.3", 2}, {"1234567890.0", "1.0", 2}, {strings.Repeat("1.", 16) + "1", strings.Repeat("1.", 16) + "1", 2}, {"", "1", 2}, {"1..2", "1.0.2", 2}, {"1.-1", "1.0", 2},
	} {
		if got := CompareVersions(test.left, test.right, limitsForTest()); got != test.want {
			t.Errorf("CompareVersions(%q, %q) = %d; want %d", test.left, test.right, got, test.want)
		}
	}
}

func TestObserveApplicationReadsOnlyTheSelectedSettledField(t *testing.T) {
	answer := func(t *testing.T, apps ...map[string]any) []byte {
		t.Helper()
		list := []any{}
		for _, app := range apps {
			list = append(list, app)
		}
		raw, err := plist.Marshal(map[string]any{"InstalledApplicationList": list})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	other := map[string]any{"Identifier": "com.example.other", "ShortVersion": "9.9"}
	for _, test := range []struct {
		name         string
		raw          []byte
		field        string
		state, value string
	}{
		{"absent", answer(t, other), "CFBundleShortVersionString", "absent", ""},
		{"short version", answer(t, other, map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.3", "Version": "123", "Installing": false}), "CFBundleShortVersionString", "reported", "1.2.3"},
		{"bundle version", answer(t, map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.3", "Version": "123"}), "CFBundleVersion", "reported", "123"},
		{"other field only", answer(t, map[string]any{"Identifier": "com.example.tool", "Version": "1.2.3"}), "CFBundleShortVersionString", "unknown", ""},
		{"installing", answer(t, map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.3", "Installing": true}), "CFBundleShortVersionString", "unknown", ""},
		{"ambiguous", answer(t, map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.3"}, map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.2"}), "CFBundleShortVersionString", "unknown", ""},
		{"unreadable", []byte("not a plist"), "CFBundleShortVersionString", "unknown", ""},
		{"longer than the published bound", answer(t, map[string]any{"Identifier": "com.example.tool", "ShortVersion": strings.Repeat("1", limitsForTest().ObservedVersionBytes+1)}), "CFBundleShortVersionString", "unknown", ""},
		{"at the published bound", answer(t, map[string]any{"Identifier": "com.example.tool", "ShortVersion": strings.Repeat("1", limitsForTest().ObservedVersionBytes)}), "CFBundleShortVersionString", "reported", strings.Repeat("1", limitsForTest().ObservedVersionBytes)},
		{"reported beside a nameless app", answer(t, map[string]any{"BundleSize": 4096}, map[string]any{"Identifier": "com.example.tool", "ShortVersion": "1.2.3"}), "CFBundleShortVersionString", "reported", "1.2.3"},
	} {
		state, value := ObserveApplication(test.raw, "com.example.tool", test.field, limitsForTest().ObservedVersionBytes)
		if state != test.state || value != test.value {
			t.Errorf("%s = %s %q; want %s %q", test.name, state, value, test.state, test.value)
		}
	}
}
