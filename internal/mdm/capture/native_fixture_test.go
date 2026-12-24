package capture

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestNativeIOSFixtureDoesNotRetainUncontractedStrings(t *testing.T) {
	raw, err := os.ReadFile("../command/testdata/results/apple/information.device/example2.plist")
	if err != nil {
		t.Fatal(err)
	}
	var input map[string]any
	if err := plist.Unmarshal(raw, &input); err != nil {
		t.Fatal(err)
	}
	// These are independent privacy vectors from the existing native reply,
	// not a generated copy of the implementation's key classification.
	vectors := []struct{ key, value string }{
		{"BluetoothMAC", "58:fe:f7:70:9d:9e"},
		{"WiFiMAC", "58:fe:f5:80:29:f3"},
		{"EASDeviceIdentifier", "V2UVOT7J157L7C1FLLSAABSOV4"},
		{"ICCID", "8901 0030 0000 0336 1196"},
	}
	query := input["QueryResponses"].(map[string]any)
	for _, vector := range vectors {
		if query[vector.key] != vector.value {
			t.Fatalf("native fixture vector changed: %s", vector.key)
		}
	}
	subscriptions := query["ServiceSubscriptions"].([]any)
	if subscriptions[0].(map[string]any)["PhoneNumber"] != "+12018675309" || subscriptions[1].(map[string]any)["EID"] != "89049032004008882600004821436874" {
		t.Fatal("native nested privacy vectors changed")
	}
	query["UnfamiliarExtension"] = "unlisted-sensitive-extension"
	query["UnrecognisedContainer"] = []any{"unlisted-array-identity"}
	raw, err = plist.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	redacted, paths, err := redact(raw, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"58:fe:f7:70:9d:9e", "58:fe:f5:80:29:f3", "V2UVOT7J157L7C1FLLSAABSOV4", "8901 0030 0000 0336 1196", "6905 4911 1205 0650 3488", "89049032004008882600004821436874", "+12018675309", "+14152739164", "EB91134A-B155-4DAB-9D35-CB2EAF82615D", "FDG4225C-L9OY-89BM-JF38-36JR4JOL76B3", "unlisted-sensitive-extension", "unlisted-array-identity"} {
		if bytes.Contains(redacted, []byte(value)) {
			t.Error("native or unknown string privacy vector survived redaction")
		}
	}
	var output map[string]any
	if err := plist.Unmarshal(redacted, &output); err != nil {
		t.Fatal(err)
	}
	after := output["QueryResponses"].(map[string]any)
	for _, key := range []string{"ProductName", "OSVersion", "BuildVersion", "Model"} {
		if !reflect.DeepEqual(query[key], after[key]) {
			t.Fatalf("contracted kept value changed: %s", key)
		}
	}
	for _, key := range []string{"BluetoothMAC", "WiFiMAC", "EASDeviceIdentifier", "ICCID", "PhoneNumber", "UnfamiliarExtension"} {
		tagged, ok := after[key].(string)
		if !ok || !strings.HasPrefix(tagged, "hmac-sha256:") {
			t.Errorf("missing string HMAC tag: %s", key)
		}
	}
	pathSet := map[string]bool{}
	for _, path := range paths {
		pathSet[path] = true
	}
	for _, path := range []string{"/QueryResponses/BluetoothMAC", "/QueryResponses/ServiceSubscriptions/[]/EID", "/QueryResponses/UnfamiliarExtension", "/QueryResponses/UnrecognisedContainer/[]"} {
		if !pathSet[path] {
			t.Errorf("missing redacted path: %s", path)
		}
	}
}
