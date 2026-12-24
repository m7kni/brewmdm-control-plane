package capture

import (
	"bytes"
	"encoding/base64"
	"reflect"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestUnknownStringsAndDataAlwaysTagged(t *testing.T) {
	input := map[string]any{
		"UnknownField": "unlisted-string-value",
		"UnknownArray": []any{"unlisted-array-value"},
		"productname":  "uncontracted-casing-value",
		"Token":        map[string]any{"ProductName": "sensitive-parent-value"},
		"Model":        []byte("data-under-kept-key"),
		"MDMOptions":   map[string]any{"BootstrapTokenAllowed": true, "PromptUserToAllowBootstrapTokenForAuthentication": false},
	}
	raw, err := plist.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	redacted, _, err := redact(raw, bytes.Repeat([]byte{8}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := plist.Unmarshal(redacted, &result); err != nil {
		t.Fatal(err)
	}
	for _, value := range []any{result["UnknownField"], result["UnknownArray"].([]any)[0], result["productname"], result["Token"].(map[string]any)["ProductName"]} {
		if tagged, ok := value.(string); !ok || !strings.HasPrefix(tagged, "hmac-sha256:") {
			t.Fatal("noncontracted string escaped tagging")
		}
	}
	if !bytes.HasPrefix(result["Model"].([]byte), []byte("hmac-sha256:")) {
		t.Fatal("data under kept string key escaped tagging")
	}
	if !reflect.DeepEqual(input["MDMOptions"], result["MDMOptions"]) {
		t.Fatal("documented token-policy boolean facts changed")
	}
}

func TestRedactionPreservesShapeAndKeptValues(t *testing.T) {
	secrets := map[string]any{
		"UDID": "private-udid-123", "SerialNumber": "private-serial-456", "IMEI": "private-imei-789", "MEID": "private-meid-012", "DeviceName": "private-device-name", "EnrollmentID": "private-enrollment-id",
		"Token": []byte("private-token-bytes"), "PushMagic": "private-push-magic", "BootstrapToken": []byte("private-bootstrap-token"), "IdentityCertificate": []byte("private-certificate-bytes"),
	}
	input := map[string]any{"MessageType": "Authenticate", "ProductName": "iPhone17,1", "OSVersion": "27.0", "BuildVersion": "24A123", "Model": "iPhone17,1", "IsSupervised": true, "Count": uint64(2), "Nested": []any{secrets}}
	raw, err := plist.Marshal(input)
	if err != nil {
		t.Fatal(err)
	}
	output, keys, err := redact(raw, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var before, after map[string]any
	if err := plist.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	if err := plist.Unmarshal(output, &after); err != nil {
		t.Fatal(err)
	}
	for key, original := range before {
		if key != "Nested" && !reflect.DeepEqual(original, after[key]) {
			t.Fatalf("kept key %s changed", key)
		}
	}
	redacted := after["Nested"].([]any)[0].(map[string]any)
	original := before["Nested"].([]any)[0].(map[string]any)
	if len(redacted) != len(original) || len(keys) != len(secrets) {
		t.Errorf("key presence/provenance changed: %d/%d keys=%v", len(redacted), len(original), keys)
	}
	for key, value := range secrets {
		var plaintext []byte
		switch typed := value.(type) {
		case string:
			plaintext = []byte(typed)
		case []byte:
			plaintext = typed
		}
		if bytes.Contains(output, plaintext) || bytes.Contains(output, []byte(base64.StdEncoding.EncodeToString(plaintext))) {
			t.Errorf("clear secret at key %s survived", key)
		}
		if reflect.TypeOf(original[key]) != reflect.TypeOf(redacted[key]) || reflect.DeepEqual(original[key], redacted[key]) {
			t.Errorf("key %s was not type-preservingly redacted", key)
		}
	}
	again, _, err := redact(raw, bytes.Repeat([]byte{1}, 32))
	if err != nil || !bytes.Equal(again, output) {
		t.Fatal("same capture did not produce stable HMAC tags")
	}
	other, _, err := redact(raw, bytes.Repeat([]byte{2}, 32))
	if err != nil || bytes.Equal(other, output) {
		t.Fatal("different capture reused HMAC tags")
	}
}
