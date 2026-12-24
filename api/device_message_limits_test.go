package adminapi

import (
	"strings"
	"testing"
)

func TestDeviceMessageLimitsAreReadStrictly(t *testing.T) {
	t.Parallel()
	if _, err := DeviceMessageLimitsV1(); err != nil {
		t.Fatal(err)
	}
	source := string(deviceMessageLimitsJSON)
	for name, raw := range map[string]string{
		"zero bound":     strings.Replace(source, "\"maximumRecipients\": 5000", "\"maximumRecipients\": 0", 1),
		"missing bound":  strings.Replace(source, "  \"deviceChanges\": 50,\n", "", 1),
		"unknown member": strings.Replace(source, "{", "{\"unknown\": 1,", 1),
		"duplicate":      strings.Replace(source, "{", "{\"formatVersion\": 1,", 1),
		"version":        strings.Replace(source, "\"formatVersion\": 1", "\"formatVersion\": 2", 1),
		"trailing":       source + "{}",
	} {
		if raw == source {
			t.Fatalf("%s: the fixture did not change", name)
		}
		if _, err := parseDeviceMessageLimits([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// Send and grace both enforce the companion protocol's expiry. A second
// expiry in the server document could drift without changing either path.
func TestDeviceMessageLimitsRejectLocalExpiry(t *testing.T) {
	t.Parallel()
	source := string(deviceMessageLimitsJSON)
	if strings.Contains(source, `"expiryMaximumDays"`) {
		t.Fatal("server document still declares a second expiry limit")
	}
	withExpiry := strings.Replace(source, "{", `{"expiryMaximumDays":1,`, 1)
	if _, err := parseDeviceMessageLimits([]byte(withExpiry)); err == nil {
		t.Fatal("accepted an expiry outside the companion protocol")
	}
}
