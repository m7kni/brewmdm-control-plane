package configvariable

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestExpandStringSinglePassAndBounds(t *testing.T) {
	values := map[string]string{
		"serial_number": "SN-100",
		"user_name":     "Alex & Co",
		"nested":        "{{serial_number}}",
		"blank":         "   ",
	}
	lookup := func(name string) (string, error) {
		v, ok := values[name]
		if !ok {
			return "", ErrUnresolved
		}
		return v, nil
	}

	remaining := uint64(128)
	got, err := ExpandString("Device {{serial_number}} ({{user_name}})", lookup, &remaining)
	if err != nil || got != "Device SN-100 (Alex & Co)" {
		t.Fatalf("ExpandString = %q, %v", got, err)
	}

	// Unclosed, empty, unknown, blank, recursive marker, and budget exceeded all fail closed.
	for _, tc := range []struct {
		name   string
		input  string
		budget uint64
	}{
		{"unclosed", "prefix {{serial_number", 128},
		{"empty-name", "prefix {{}}", 128},
		{"unknown", "prefix {{missing}}", 128},
		{"blank-value", "prefix {{blank}}", 128},
		{"value-with-marker", "prefix {{nested}}", 128},
		{"budget-exceeded", "{{serial_number}}{{serial_number}}", 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := tc.budget
			if out, err := ExpandString(tc.input, lookup, &budget); !errors.Is(err, ErrUnresolved) || out != "" {
				t.Fatalf("%s = (%q, %v), want ErrUnresolved", tc.name, out, err)
			}
		})
	}

	// Transient infrastructure errors are preserved, not masked as ErrUnresolved.
	transient := errors.New("database unavailable")
	budget := uint64(64)
	if _, err := ExpandString("{{serial_number}}", func(string) (string, error) { return "", transient }, &budget); !errors.Is(err, transient) {
		t.Fatalf("transient error = %v, want %v", err, transient)
	}
}

func TestExpandJSONEscapesNestedAndSkip(t *testing.T) {
	lookup := func(name string) (string, error) {
		switch name {
		case "serial_number":
			return `SN "1" & <2>`, nil
		case "user_email":
			return "alex@example.test", nil
		default:
			return "", ErrUnresolved
		}
	}

	// Plain JSON with no marker returns unchanged bytes and changed=false.
	plain := []byte(`{"Count":42,"Label":"plain"}`)
	out, changed, err := ExpandJSON(plain, 1024, lookup, nil)
	if err != nil || changed || !bytes.Equal(out, plain) {
		t.Fatalf("plain JSON = (%q, %v, %v)", out, changed, err)
	}

	// Unicode-escaped marker \u007b\u007b is still detected and expanded.
	escaped := []byte(`{"Nested":[{"Email":"\u007b\u007buser_email\u007d\u007d","Serial":"{{serial_number}}","Keep":"BREWMDM-PROTECTED:11111111-1111-4111-8111-111111111111","Port":443}]}`)
	skip := func(s string) bool { return strings.HasPrefix(s, "BREWMDM-PROTECTED:") }
	out, changed, err = ExpandJSON(escaped, 4096, lookup, skip)
	if err != nil || !changed {
		t.Fatalf("ExpandJSON escaped = (%q, %v, %v)", out, changed, err)
	}
	var decoded struct {
		Nested []struct {
			Email  string `json:"Email"`
			Serial string `json:"Serial"`
			Keep   string `json:"Keep"`
			Port   int    `json:"Port"`
		} `json:"Nested"`
	}
	if err := json.Unmarshal(out, &decoded); err != nil || len(decoded.Nested) != 1 ||
		decoded.Nested[0].Email != "alex@example.test" ||
		decoded.Nested[0].Serial != `SN "1" & <2>` ||
		decoded.Nested[0].Keep != "BREWMDM-PROTECTED:11111111-1111-4111-8111-111111111111" ||
		decoded.Nested[0].Port != 443 {
		t.Fatalf("decoded JSON = %+v, err=%v", decoded, err)
	}

	// Key-position placeholders and oversized outputs are refused.
	if _, _, err := ExpandJSON([]byte(`{"{{serial_number}}":"value"}`), 1024, lookup, nil); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("key-position err = %v, want ErrUnresolved", err)
	}
	if _, _, err := ExpandJSON([]byte(`{"Label":"{{serial_number}}"}`), 8, lookup, nil); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("oversized err = %v, want ErrUnresolved", err)
	}
}

func TestExpandProfilePlistEscapingIdentityProtectionAndEntities(t *testing.T) {
	lookup := func(name string) (string, error) {
		switch name {
		case "serial_number":
			return `A&B <C> "D" 'E'`, nil
		case "device_name":
			return "Lab Mac", nil
		case "bad_ctrl":
			return "bad\x00value", nil
		default:
			return "", ErrUnresolved
		}
	}

	// XML numeric entity smuggling &#123;&#123; is detected and expanded, while
	// non-string plist scalars (data, integer, true) survive verbatim.
	raw := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadIdentifier</key><string>com.example.unit</string>
<key>PayloadUUID</key><string>11111111-1111-4111-8111-111111111111</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadDisplayName</key><string>&#123;&#123;device_name&#125;&#125;</string>
<key>PayloadContent</key><array><dict>
<key>PayloadType</key><string>com.example.app</string>
<key>PayloadIdentifier</key><string>com.example.app.inner</string>
<key>PayloadUUID</key><string>22222222-2222-4222-8222-222222222222</string>
<key>PayloadVersion</key><integer>1</integer>
<key>Serial</key><string>{{serial_number}}</string>
<key>Enabled</key><true/>
<key>Blob</key><data>AQID</data>
</dict></array>
</dict></plist>`)

	out, changed, err := ExpandProfilePlist(raw, 65536, lookup)
	if err != nil || !changed {
		t.Fatalf("ExpandProfilePlist = %v, changed=%v", err, changed)
	}
	var parsed struct {
		PayloadDisplayName string           `plist:"PayloadDisplayName"`
		PayloadContent     []map[string]any `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("plist.Unmarshal expanded profile: %v", err)
	}
	if parsed.PayloadDisplayName != "Lab Mac" || parsed.PayloadContent[0]["Serial"] != `A&B <C> "D" 'E'` ||
		parsed.PayloadContent[0]["Enabled"] != true || !bytes.Equal(parsed.PayloadContent[0]["Blob"].([]byte), []byte{1, 2, 3}) {
		t.Fatalf("expanded profile = %#v", parsed)
	}

	// Protected identity keys, dict keys, non-string scalars and invalid XML 1.0 control chars are refused.
	for name, bad := range map[string]string{
		"payload-identifier": `<plist version="1.0"><dict><key>PayloadIdentifier</key><string>{{serial_number}}</string></dict></plist>`,
		"payload-uuid":       `<plist version="1.0"><dict><key>PayloadUUID</key><string>{{serial_number}}</string></dict></plist>`,
		"payload-type":       `<plist version="1.0"><dict><key>PayloadType</key><string>{{serial_number}}</string></dict></plist>`,
		"dict-key":           `<plist version="1.0"><dict><key>{{serial_number}}</key><string>ok</string></dict></plist>`,
		"data-scalar":        `<plist version="1.0"><dict><key>Blob</key><data>{{serial_number}}</data></dict></plist>`,
		"xml-control-char":   `<plist version="1.0"><dict><key>Note</key><string>{{bad_ctrl}}</string></dict></plist>`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ExpandProfilePlist([]byte(bad), 65536, lookup); !errors.Is(err, ErrUnresolved) {
				t.Fatalf("%s err = %v, want ErrUnresolved", name, err)
			}
		})
	}
}

func TestExpandManagedAppConfigCommand(t *testing.T) {
	lookup := func(name string) (string, error) {
		switch name {
		case "serial_number":
			return "SN-APP-1", nil
		case "user_email":
			return "app@example.test", nil
		default:
			return "", ErrUnresolved
		}
	}

	settings := []byte(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CommandUUID</key><string>cmd-1</string>
<key>Command</key><dict>
<key>RequestType</key><string>Settings</string>
<key>Settings</key><array>
<dict>
<key>Item</key><string>ApplicationConfiguration</string>
<key>Identifier</key><string>com.example.app</string>
<key>Configuration</key><dict>
<key>Email</key><string>{{user_email}}</string>
<key>Items</key><array><string>{{serial_number}}</string></array>
</dict>
</dict>
</array>
</dict>
</dict></plist>`)
	out, changed, err := ExpandManagedAppConfigCommand("Settings", settings, 65536, lookup)
	if err != nil || !changed {
		t.Fatalf("Settings expand = %v, changed=%v", err, changed)
	}
	var parsed struct {
		Command struct {
			Settings []struct {
				Configuration map[string]any `plist:"Configuration"`
			} `plist:"Settings"`
		} `plist:"Command"`
	}
	if err := plist.Unmarshal(out, &parsed); err != nil || len(parsed.Command.Settings) != 1 {
		t.Fatalf("unmarshal Settings: %v", err)
	}
	cfg := parsed.Command.Settings[0].Configuration
	if cfg["Email"] != "app@example.test" || cfg["Items"].([]any)[0] != "SN-APP-1" {
		t.Fatalf("expanded Settings Configuration = %#v", cfg)
	}

	// Placeholder in ApplicationConfiguration Identifier is refused.
	badID := bytes.ReplaceAll(settings, []byte("com.example.app"), []byte("com.example.{{serial_number}}"))
	if _, _, err := ExpandManagedAppConfigCommand("Settings", badID, 65536, lookup); !errors.Is(err, ErrUnresolved) {
		t.Fatalf("bad Identifier err = %v, want ErrUnresolved", err)
	}

	// InstallApplication Configuration expands cleanly.
	installApp := []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>CommandUUID</key><string>cmd-2</string><key>Command</key><dict><key>RequestType</key><string>InstallApplication</string><key>iTunesStoreID</key><integer>123</integer><key>Configuration</key><dict><key>Serial</key><string>{{serial_number}}</string></dict></dict></dict></plist>`)
	out, changed, err = ExpandManagedAppConfigCommand("InstallApplication", installApp, 65536, lookup)
	if err != nil || !changed {
		t.Fatalf("InstallApplication expand = %v, changed=%v", err, changed)
	}
	if !bytes.Contains(out, []byte("<string>SN-APP-1</string>")) {
		t.Fatalf("InstallApplication output missing expanded serial: %s", string(out))
	}
}

func TestHasDataAssetMarkerDistinguishesStructuredAndBinaryMediaTypes(t *testing.T) {
	if !HasDataAssetMarker("application/plist", []byte("<string>{{serial_number}}</string>")) {
		t.Fatal("application/plist template was not detected")
	}
	if !HasDataAssetMarker("application/json; charset=utf-8", []byte(`{"x":"\u007b\u007bserial_number\u007d\u007d"}`)) {
		t.Fatal("application/json escaped template was not detected")
	}
	if !HasDataAssetMarker("text/plain", []byte("{{user_email}}")) {
		t.Fatal("text/plain template was not detected")
	}
	if HasDataAssetMarker("application/zip", []byte("PK{{serial_number}}")) {
		t.Fatal("binary zip bytes were falsely flagged as a template")
	}
	if HasDataAssetMarker("application/octet-stream", []byte("{{serial_number}}")) {
		t.Fatal("octet-stream bytes were falsely flagged as a template")
	}
}
