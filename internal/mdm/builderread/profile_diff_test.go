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
